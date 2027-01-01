package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var scannerUAs = []string{
	"sqlmap", "nikto", "acunetix", "nessus", "masscan", "nmap scripting engine",
	"dirbuster", "gobuster", "wfuzz", "nuclei", "havij", "appscan", "w3af", "openvas",
}

type bruteContextKey struct{}

type bruteRequestInfo struct {
	ip        string
	host      string
	siteName  string
	siteMode  string
	cfg       *Config
	isObserve bool
}

type certEntry struct {
	cert     *tls.Certificate
	leaf     *x509.Certificate
	certPath string
}

type certBundle struct {
	certs       map[string]*tls.Certificate // 精确域名 / 通配符 pattern -> 证书
	wildcards   []string                    // 所有通配符 pattern，按更具体优先排序（确定顺序）
	entries     []*certEntry                // 全部去重证书（按路径排序，保证兜底确定）
	defaultCert *tls.Certificate            // 兜底证书：确定性选择且优先未过期
	sig         string
}

type ProxyManager struct {
	app   *App
	mu    sync.Mutex
	http  *http.Server
	https *http.Server
	lnH   net.Listener
	lnS   net.Listener

	runningHTTP  string
	runningHTTPS string
	bundle       atomic.Pointer[certBundle]
	upstreamTx   *sniTransport
	tlsInsecure  bool
	caFile       string

	headerTimeoutSec int
	mirrorSrv        *http.Server
	mirrorLn         net.Listener
	runningMirror    string
}

// sniContextKey 用于在同一次回源请求中传递上游 SNI 主机名与是否跳过证书校验。
type sniContextKey struct{}

type upstreamTLSMeta struct {
	serverName    string
	insecure      bool
	headerTimeout time.Duration
}

// sniTransport 按 (上游地址, SNI 域名, TLS校验策略) 隔离 http.Transport 连接池，
// 避免共享 Transport 以 127.0.0.1 作为 SNI 导致 Nginx 命中默认站点或串站复用连接。
type sniTransport struct {
	mu      sync.Mutex
	baseTLS *tls.Config
	caFile  string
	cache   map[string]*http.Transport
}

func newSNIClientTransport(tlsCfg *tls.Config, caFile string) *sniTransport {
	return &sniTransport{
		baseTLS: tlsCfg,
		caFile:  caFile,
		cache:   make(map[string]*http.Transport),
	}
}

func (t *sniTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	meta := upstreamTLSMeta{}
	if v, ok := req.Context().Value(sniContextKey{}).(upstreamTLSMeta); ok {
		meta = v
	}
	t.mu.Lock()
	tr := t.getTransportLocked(meta, req.URL.Host)
	t.mu.Unlock()
	return tr.RoundTrip(req)
}

func (t *sniTransport) getTransportLocked(meta upstreamTLSMeta, targetHost string) *http.Transport {
	ht := meta.headerTimeout
	if ht <= 0 {
		ht = 120 * time.Second
	}
	key := targetHost + "|" + strings.ToLower(meta.serverName) + "|" + strconv.FormatBool(meta.insecure) + "|" + strconv.Itoa(int(ht/time.Second))
	if tr, ok := t.cache[key]; ok {
		return tr
	}
	if len(t.cache) >= 512 {
		// 防止海量随机子域 Host 头导致连接池无限膨胀
		for _, old := range t.cache {
			old.CloseIdleConnections()
		}
		t.cache = make(map[string]*http.Transport)
	}
	tlsCfg := t.baseTLS.Clone()
	tlsCfg.ServerName = meta.serverName
	tlsCfg.InsecureSkipVerify = meta.insecure
	tr := &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: ht,
		TLSClientConfig:       tlsCfg,
	}
	t.cache[key] = tr
	return tr
}

func (t *sniTransport) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, tr := range t.cache {
		tr.CloseIdleConnections()
	}
}

func isLoopbackUpstreamHost(u *url.URL) bool {
	if u == nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func NewProxyManager(app *App) *ProxyManager {
	pm := &ProxyManager{app: app}
	pm.configureUpstream(DefaultConfig())
	pm.bundle.Store(&certBundle{certs: map[string]*tls.Certificate{}})
	return pm
}

func (pm *ProxyManager) configureUpstream(cfg *Config) {
	htSec := cfg.UpstreamHeaderTimeoutSec
	if htSec < 10 || htSec > 3600 {
		htSec = 120
	}
	if pm.upstreamTx != nil && pm.tlsInsecure == cfg.UpstreamTLSInsecure && pm.caFile == cfg.UpstreamCAFile && pm.headerTimeoutSec == htSec {
		return
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.UpstreamTLSInsecure,
	}
	if cfg.UpstreamCAFile != "" {
		pemData, err := os.ReadFile(cfg.UpstreamCAFile)
		if err != nil {
			log.Printf("[kwafd] 读取上游 CA 失败 %s: %v", cfg.UpstreamCAFile, err)
		} else {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pemData) {
				tlsCfg.RootCAs = pool
			} else {
				log.Printf("[kwafd] 上游 CA 文件无有效证书: %s", cfg.UpstreamCAFile)
			}
		}
	}
	oldTx := pm.upstreamTx
	pm.upstreamTx = newSNIClientTransport(tlsCfg, cfg.UpstreamCAFile)
	pm.tlsInsecure = cfg.UpstreamTLSInsecure
	pm.caFile = cfg.UpstreamCAFile
	pm.headerTimeoutSec = htSec
	if oldTx != nil {
		oldTx.CloseIdleConnections()
	}
}

func (pm *ProxyManager) Status() map[string]interface{} {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	b := pm.bundle.Load()
	certHosts := 0
	if b != nil {
		certHosts = len(b.certs)
	}
	return map[string]interface{}{
		"listening":      pm.http != nil || pm.https != nil,
		"http_listener":  pm.runningHTTP,
		"https_listener": pm.runningHTTPS,
		"cert_hosts":     certHosts,
	}
}

type certSource struct {
	siteName string
	domains  []string
	certPath string
	keyPath  string
}

// collectCertSources 汇总各站点的证书路径与域名；实时读取 vhost 以支持宝塔后续补配/续签证书后自动生效。
func collectCertSources(cfg *Config) []certSource {
	keys := make([]string, 0, len(cfg.Sites))
	for k := range cfg.Sites {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sources := make([]certSource, 0, len(keys))
	for _, k := range keys {
		s := cfg.Sites[k]
		if s == nil {
			continue
		}
		certPath, keyPath := s.SSLCert, s.SSLKey
		seenD := map[string]bool{}
		domains := []string{}
		addD := func(d string) {
			d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
			if d != "" && !seenD[d] {
				seenD[d] = true
				domains = append(domains, d)
			}
		}
		for _, d := range s.Domains {
			addD(d)
		}
		vhPath := s.VhostFile
		if vhPath == "" && regexp.MustCompile(`^[a-zA-Z0-9._*-]+$`).MatchString(s.Name) && !strings.Contains(s.Name, "..") {
			vhPath = filepath.Join(VhostDir, s.Name+".conf")
		}
		if vhPath != "" {
			if b, err := os.ReadFile(vhPath); err == nil {
				vDomains, vCert, vKey := parseVhostMeta(string(b))
				if vCert != "" && vKey != "" {
					certPath, keyPath = vCert, vKey
				}
				for _, d := range vDomains {
					addD(d)
				}
			}
		}
		sort.Strings(domains)
		sources = append(sources, certSource{siteName: s.Name, domains: domains, certPath: certPath, keyPath: keyPath})
	}
	return sources
}

func certSignature(cfg *Config) string {
	var sb strings.Builder
	for _, src := range collectCertSources(cfg) {
		if src.certPath == "" || src.keyPath == "" {
			continue
		}
		sb.WriteString(src.siteName)
		sb.WriteString("|")
		sb.WriteString(strings.Join(src.domains, ","))
		sb.WriteString("|")
		for _, p := range []string{src.certPath, src.keyPath} {
			st, err := os.Stat(p)
			if err != nil {
				sb.WriteString(p)
				sb.WriteString("|missing|")
				continue
			}
			sb.WriteString(p)
			sb.WriteString("|")
			sb.WriteString(strconv.FormatInt(st.Size(), 10))
			sb.WriteString("|")
			sb.WriteString(strconv.FormatInt(st.ModTime().UnixNano(), 10))
			sb.WriteString(";")
		}
	}
	return sb.String()
}

func certCoversHost(leaf *x509.Certificate, host string) bool {
	if leaf == nil || host == "" {
		return false
	}
	return leaf.VerifyHostname(host) == nil
}

func (pm *ProxyManager) rebuildCerts(cfg *Config) {
	sig := certSignature(cfg)
	if cur := pm.bundle.Load(); cur != nil && cur.sig == sig {
		return
	}
	sources := collectCertSources(cfg)
	newCerts := map[string]*tls.Certificate{}
	pairCerts := map[string]*tls.Certificate{}
	entries := []*certEntry{}
	seenEntry := map[string]bool{}

	for _, src := range sources {
		if src.certPath == "" || src.keyPath == "" {
			continue
		}
		pairKey := src.certPath + "|" + src.keyPath
		cert, ok := pairCerts[pairKey]
		if !ok {
			loaded, err := tls.LoadX509KeyPair(src.certPath, src.keyPath)
			if err != nil {
				log.Printf("[kwafd] 加载站点证书失败 site=%s cert=%s: %v", src.siteName, src.certPath, err)
				pairCerts[pairKey] = nil
				continue
			}
			if len(loaded.Certificate) > 0 {
				if leaf, perr := x509.ParseCertificate(loaded.Certificate[0]); perr == nil {
					loaded.Leaf = leaf
				}
			}
			cert = &loaded
			pairCerts[pairKey] = cert
		}
		if cert == nil {
			continue
		}
		if !seenEntry[pairKey] {
			seenEntry[pairKey] = true
			entries = append(entries, &certEntry{cert: cert, leaf: cert.Leaf, certPath: src.certPath})
		}
		// 显式站点域名映射始终写入，不能被共享同一证书的其他站点跳过
		for _, d := range src.domains {
			if existing, exists := newCerts[d]; exists && existing != cert {
				if !certCoversHost(existing.Leaf, d) && certCoversHost(cert.Leaf, d) {
					newCerts[d] = cert
				}
				continue
			}
			newCerts[d] = cert
		}
	}

	// 补充证书自身 SAN 与 CN（如 *.kuma2.cn），不覆盖显式 server_name 映射
	for _, e := range entries {
		if e.leaf == nil {
			continue
		}
		sans := append([]string{}, e.leaf.DNSNames...)
		for _, ip := range e.leaf.IPAddresses {
			sans = append(sans, ip.String())
		}
		if e.leaf.Subject.CommonName != "" {
			sans = append(sans, e.leaf.Subject.CommonName)
		}
		for _, san := range sans {
			d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(san, ".")))
			if d != "" {
				if _, ok := newCerts[d]; !ok {
					newCerts[d] = e.cert
				}
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].certPath < entries[j].certPath })
	wildcards := []string{}
	for d := range newCerts {
		if strings.HasPrefix(d, "*.") {
			wildcards = append(wildcards, d)
		}
	}
	sort.Slice(wildcards, func(i, j int) bool {
		if len(wildcards[i]) != len(wildcards[j]) {
			return len(wildcards[i]) > len(wildcards[j])
		}
		return wildcards[i] < wildcards[j]
	})

	// 确定性兜底证书：优先选择当前时间有效且未过期的证书，避免回退到过期的默认 IP 证书
	now := time.Now()
	var defaultCert *tls.Certificate
	for _, e := range entries {
		if defaultCert == nil {
			defaultCert = e.cert
		}
		if e.leaf != nil && now.After(e.leaf.NotBefore) && now.Add(24*time.Hour).Before(e.leaf.NotAfter) {
			defaultCert = e.cert
			break
		}
	}

	pm.bundle.Store(&certBundle{certs: newCerts, wildcards: wildcards, entries: entries, defaultCert: defaultCert, sig: sig})
}

func (pm *ProxyManager) lookupCert(name string) *tls.Certificate {
	b := pm.bundle.Load()
	if b == nil {
		return nil
	}
	if name == "" {
		return b.defaultCert
	}
	if c, ok := b.certs[name]; ok {
		return c
	}
	for _, pattern := range b.wildcards {
		if matchDomain(pattern, name) {
			if c, ok := b.certs[pattern]; ok {
				return c
			}
		}
	}
	for _, e := range b.entries {
		if certCoversHost(e.leaf, name) {
			return e.cert
		}
	}
	return b.defaultCert
}

func (pm *ProxyManager) getCertificate(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(chi.ServerName), "."))
	c := pm.lookupCert(name)
	if c != nil {
		return c, nil
	}
	return nil, errors.New("没有可用 SSL 证书")
}

func listenWithRetry(addr string, maxWait time.Duration) (net.Listener, error) {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (pm *ProxyManager) Apply(cfg *Config) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.configureUpstream(cfg)
	pm.rebuildCerts(cfg)

	wantHTTP := ""
	wantHTTPS := ""
	if cfg.ProxyEnabled {
		wantHTTP = cfg.HTTPListen
		if b := pm.bundle.Load(); b != nil && len(b.certs) > 0 {
			wantHTTPS = cfg.HTTPSListen
		}
	}

	if pm.runningHTTP != wantHTTP {
		if pm.http != nil {
			shutdownServer(pm.http)
			pm.http = nil
			pm.lnH = nil
			pm.runningHTTP = ""
		}
		if wantHTTP != "" {
			ln, err := listenWithRetry(wantHTTP, 10*time.Second)
			if err != nil {
				return fmt.Errorf("HTTP 监听 %s 失败（端口可能被 Nginx 占用）: %v", wantHTTP, err)
			}
			srv := &http.Server{
				Handler:           pm.app,
				ReadHeaderTimeout: 15 * time.Second,
				IdleTimeout:       90 * time.Second,
				MaxHeaderBytes:    1 << 20,
				ErrorLog:          log.New(&tlsErrWriter{app: pm.app}, "", 0),
			}
			pm.http = srv
			pm.lnH = ln
			pm.runningHTTP = wantHTTP
			go func() {
				if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
					log.Printf("[kwafd] HTTP 服务退出: %v", err)
				}
			}()
		}
	}

	if pm.runningHTTPS != wantHTTPS {
		if pm.https != nil {
			shutdownServer(pm.https)
			pm.https = nil
			pm.lnS = nil
			pm.runningHTTPS = ""
		}
		if wantHTTPS != "" {
			ln, err := listenWithRetry(wantHTTPS, 10*time.Second)
			if err != nil {
				return fmt.Errorf("HTTPS 监听 %s 失败: %v", wantHTTPS, err)
			}
			tlsCfg := &tls.Config{
				GetCertificate: pm.getCertificate,
				MinVersion:     tls.VersionTLS12,
			}
			srv := &http.Server{
				Handler:           pm.app,
				ReadHeaderTimeout: 15 * time.Second,
				IdleTimeout:       90 * time.Second,
				MaxHeaderBytes:    1 << 20,
				TLSConfig:         tlsCfg,
				ErrorLog:          log.New(&tlsErrWriter{app: pm.app}, "", 0),
			}
			pm.https = srv
			pm.lnS = ln
			pm.runningHTTPS = wantHTTPS
			fpLn := &fingerprintListener{Listener: ln, store: pm.app.getAdv().fps}
			go func() {
				if err := srv.Serve(tls.NewListener(fpLn, tlsCfg)); err != nil && err != http.ErrServerClosed {
					log.Printf("[kwafd] HTTPS 服务退出: %v", err)
				}
			}()
		}
	}

	// Mirror 旁路观察监听（仅回环地址，独立于 80/443 接管状态）
	wantMirror := ""
	if cfg.MirrorEnabled {
		wantMirror = cfg.MirrorListen
	}
	if pm.runningMirror != wantMirror {
		if pm.mirrorSrv != nil {
			shutdownServer(pm.mirrorSrv)
			pm.mirrorSrv = nil
			pm.mirrorLn = nil
			pm.runningMirror = ""
		}
		if wantMirror != "" {
			ln, err := net.Listen("tcp", wantMirror)
			if err != nil {
				return fmt.Errorf("Mirror 观察监听 %s 失败: %v", wantMirror, err)
			}
			srv := &http.Server{
				Handler:           http.HandlerFunc(pm.app.serveMirror),
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       15 * time.Second,
				IdleTimeout:       30 * time.Second,
				MaxHeaderBytes:    1 << 20,
			}
			pm.mirrorSrv = srv
			pm.mirrorLn = ln
			pm.runningMirror = wantMirror
			go func() {
				if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
					log.Printf("[kwafd] Mirror 观察监听退出: %v", err)
				}
			}()
		}
	}
	return nil
}

func shutdownServer(srv *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	_ = srv.Close()
}

func (pm *ProxyManager) ShutdownAll() {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if pm.http != nil {
		shutdownServer(pm.http)
		pm.http = nil
	}
	if pm.https != nil {
		shutdownServer(pm.https)
		pm.https = nil
	}
	if pm.mirrorSrv != nil {
		shutdownServer(pm.mirrorSrv)
		pm.mirrorSrv = nil
	}
	pm.runningHTTP = ""
	pm.runningHTTPS = ""
	pm.runningMirror = ""
}

func (pm *ProxyManager) proxyToUpstream(w http.ResponseWriter, r *http.Request, cfg *Config, site *SiteConfig, bruteInfo *bruteRequestInfo) {
	incomingIsTLS := r.TLS != nil
	siteHasHTTPS := false
	if site != nil {
		siteHasHTTPS = site.HasHTTPS || site.SSLCert != "" || site.UpstreamHTTPS != ""
	}
	// HTTP-only 站点在 Nginx 上没有 18443 监听，HTTPS 请求需回源到 18080，否则会落到默认 SSL 站点串站
	upstream := cfg.UpstreamHTTP
	if incomingIsTLS && (site == nil || siteHasHTTPS) {
		upstream = cfg.UpstreamHTTPS
	}
	if site != nil {
		if incomingIsTLS && site.UpstreamHTTPS != "" {
			upstream = site.UpstreamHTTPS
		} else if !incomingIsTLS && site.UpstreamHTTP != "" {
			upstream = site.UpstreamHTTP
		} else if incomingIsTLS && !siteHasHTTPS && site.UpstreamHTTP != "" {
			upstream = site.UpstreamHTTP
		}
	}
	target, err := url.Parse(upstream)
	if err != nil || target.Host == "" {
		writeProxyError(w, http.StatusBadGateway, "上游地址配置无效: "+upstream)
		return
	}
	incomingScheme := "http"
	if incomingIsTLS {
		incomingScheme = "https"
	}

	// 回源 TLS 的 SNI 必须使用原始访问域名（而非 127.0.0.1），否则 Nginx 按默认 server 块返回错误站点
	sniHost := hostOnly(r.Host)
	// 本机回环回源不校验对端证书链/有效期（流量不离开内核回环，且部分站点使用自签或 IP 证书）；
	// 显式指定了 UpstreamCAFile 或非回环远程上游时按配置严格校验。
	insecureUpstream := cfg.UpstreamTLSInsecure || (isLoopbackUpstreamHost(target) && cfg.UpstreamCAFile == "")
	hdrTimeoutSec := cfg.UpstreamHeaderTimeoutSec
	if hdrTimeoutSec < 10 || hdrTimeoutSec > 3600 {
		hdrTimeoutSec = 120
	}
	if site != nil && site.UpstreamTimeoutSec >= 10 && site.UpstreamTimeoutSec <= 3600 {
		hdrTimeoutSec = site.UpstreamTimeoutSec
	}
	r = r.WithContext(context.WithValue(r.Context(), sniContextKey{}, upstreamTLSMeta{
		serverName: sniHost, insecure: insecureUpstream, headerTimeout: time.Duration(hdrTimeoutSec) * time.Second,
	}))

	pm.mu.Lock()
	tx := pm.upstreamTx
	pm.mu.Unlock()

	startTime := time.Now()
	adv := pm.app.getAdv()
	bcfg := cfg.Advanced
	siteProtected := site != nil && site.Mode != "off"
	doRespGuard := bcfg.ResponseGuardEnabled && siteProtected
	doHoneypot := bcfg.HoneypotEnabled && siteProtected
	learnMeta, _ := r.Context().Value(paramLearnCtxKey{}).(*paramLearnMeta)
	needBodyForExtras := bruteInfo != nil || doRespGuard || (doHoneypot && true) || learnMeta != nil

	replaceRespBody := func(resp *http.Response, status int, statusText string, body []byte, contentType string) {
		resp.StatusCode = status
		resp.Status = statusText
		if contentType != "" {
			resp.Header.Set("Content-Type", contentType)
		}
		resp.Header.Del("Content-Encoding")
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", fmt.Sprint(len(body)))
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}

	proxy := &httputil.ReverseProxy{
		Transport: tx,
		// FlushInterval 保持零值：标准库自动对 text/event-stream 与 Content-Length=-1 的流式响应立即刷新（-1），
		// WebSocket 101 升级由标准库 handleUpgradeResponse 双向透传处理。
		Director: func(req *http.Request) {
			origHost := req.Host
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			if target.Path != "" && target.Path != "/" {
				req.URL.Path = singleJoiningSlash(target.Path, req.URL.Path)
			}
			req.Host = origHost
			clientIP := pm.app.clientIP(r)
			req.Header.Del("X-Forwarded-Host")
			req.Header.Del("X-Forwarded-Proto")
			req.Header.Del("X-Forwarded-Ssl")
			req.Header.Set("X-Forwarded-Host", origHost)
			req.Header.Set("X-Forwarded-Proto", incomingScheme)
			req.Header.Set("X-Forwarded-Ssl", map[bool]string{true: "on", false: "off"}[r.TLS != nil])
			req.Header.Set("X-Forwarded-For", clientIP)
			if needBodyForExtras && req.Header.Get("Upgrade") == "" {
				req.Header.Set("Accept-Encoding", "identity")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			upstreamDur := time.Since(startTime)
			adv.rollout.RecordUpstream(resp.StatusCode, upstreamDur)
			if m := pm.app.getMetrics(); m != nil {
				m.recordUpstream(upstreamDur)
			}
			if site != nil && site.Mode != "off" {
				globalTechStacks.observeResponse(hostOnly(r.Host), resp.Header)
			}
			// WebSocket 101 与 SSE 流式响应禁止按普通响应体读取缓存，必须直接透传
			if resp.StatusCode == http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != "" {
				return nil
			}
			if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
				return nil
			}
			loc := resp.Header.Get("Location")
			if loc != "" {
				loc = strings.ReplaceAll(loc, fmt.Sprintf(":%d", cfg.UpstreamHTTPPort), "")
				loc = strings.ReplaceAll(loc, fmt.Sprintf(":%d", cfg.UpstreamHTTPSPort), "")
				loc = strings.ReplaceAll(loc, "127.0.0.1", hostOnly(r.Host))
				resp.Header.Set("Location", loc)
			}
			if !needBodyForExtras {
				return nil
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(b))
			resp.ContentLength = int64(len(b))
			resp.Header.Set("Content-Length", fmt.Sprint(len(b)))
			resp.Header.Del("Content-Encoding")
			if err != nil {
				return nil
			}

			// 1. 登录爆破判定（保持原有逻辑优先级）
			if bruteInfo != nil {
				failed := false
				for _, code := range bruteInfo.cfg.BruteStatusCodes {
					if resp.StatusCode == code {
						failed = true
						break
					}
				}
				if !failed && len(bruteInfo.cfg.BruteBodyKeywords) > 0 {
					lower := strings.ToLower(string(b))
					for _, kw := range bruteInfo.cfg.BruteBodyKeywords {
						kw = strings.TrimSpace(strings.ToLower(kw))
						if kw != "" && strings.Contains(lower, kw) {
							failed = true
							break
						}
					}
				}
				if failed {
					count := pm.app.brute.Record(bruteInfo.ip+"|"+bruteInfo.host, bruteInfo.cfg.BruteWindowSec)
					if count >= bruteInfo.cfg.BruteMaxFail {
						if bruteInfo.siteMode == "observe" {
							pm.app.events.Add(SecurityEvent{
								IP: bruteInfo.ip, Host: bruteInfo.host, Method: r.Method, URI: maskURI(r.RequestURI),
								Category: "brute", Action: "observe", Mode: "observe", UserAgent: r.UserAgent(),
								RuleMsg: "登录失败频率超限（观察模式）",
								Detail:  fmt.Sprintf("窗口内累计失败 %d 次，观察模式仅记录未封禁", count),
							})
						} else {
							banSec := bruteInfo.cfg.BruteBanSec
							pm.app.addBan(bruteInfo.ip, banSec, fmt.Sprintf("登录爆破：%d秒内失败%d次", bruteInfo.cfg.BruteWindowSec, count), "brute")
							pm.app.events.Add(SecurityEvent{
								IP: bruteInfo.ip, Host: bruteInfo.host, Method: r.Method, URI: maskURI(r.RequestURI),
								Category: "brute", Action: "ban", Mode: bruteInfo.siteMode, UserAgent: r.UserAgent(),
								RuleMsg: "触发登录爆破防护，自动临时封 IP",
								Detail:  fmt.Sprintf("累计失败 %d 次，封禁 %d 秒", count, banSec),
							})
							body := renderBlockPage(bruteInfo.ip, r.Host, r.URL.Path, 0, "触发登录爆破防护，IP 已被临时封禁", banSec)
							replaceRespBody(resp, http.StatusForbidden, "403 Forbidden", body, "text/html; charset=utf-8")
							return nil
						}
					}
				}
			}

			// 2. 响应防泄漏与脱敏
			respGuardTriggered := false
			if doRespGuard && isTextLikeContentType(resp.Header.Get("Content-Type")) {
				newBody, triggered, codeStr := processResponseGuard(b, bcfg.ResponseGuardBlock && site.Mode == "block" && inCanary(pm.app.clientIP(r), bcfg.RolloutCanaryPercent))
				if len(triggered) > 0 {
					respGuardTriggered = true
					pm.app.events.Add(SecurityEvent{
						IP: pm.app.clientIP(r), Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
						Category: "resp_guard", Action: map[bool]string{true: "mask", false: "observe"}[site.Mode == "block"],
						Mode: site.Mode, UserAgent: r.UserAgent(),
						RuleMsg: "响应敏感信息防护触发", Detail: strings.Join(triggered, "、") + "（" + codeStr + "）",
					})
					if bcfg.ResponseGuardBlock && site.Mode == "block" && inCanary(pm.app.clientIP(r), bcfg.RolloutCanaryPercent) {
						body := renderBlockPage(pm.app.clientIP(r), r.Host, r.URL.Path, 0, "响应内容包含敏感信息，已按安全策略拦截", 0)
						replaceRespBody(resp, http.StatusForbidden, "403 Forbidden", body, "text/html; charset=utf-8")
						return nil
					}
					if site.Mode == "block" {
						replaceRespBody(resp, resp.StatusCode, resp.Status, newBody, resp.Header.Get("Content-Type"))
						b = newBody
					}
				}
			}

			// 3. 参数画像自学习（仅学习未被拦截且非敏感错误泄漏的正常 2xx/3xx 响应对应参数）
			if learnMeta != nil && resp.StatusCode >= 200 && resp.StatusCode < 400 && !respGuardTriggered {
				adv.prof.Learn(learnMeta.host, learnMeta.path, learnMeta.params)
			}

			// 4. 蜜饵注入（HTML 200 页面）
			if doHoneypot && shouldInjectHoneypot(resp.StatusCode, resp.Header.Get("Content-Type"), r.URL.Path) {
				// 检查用户是否已通过 Canay 判断（蜜饵注入本身零风险，100% 流量均可投放）
				nb, _ := advInjectHoneypot(pm.app, b, hostOnly(r.Host))
				replaceRespBody(resp, resp.StatusCode, resp.Status, nb, resp.Header.Get("Content-Type"))
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			adv.rollout.RecordUpstream(502, time.Since(startTime))
			log.Printf("[kwafd] 代理上游错误 host=%s uri=%s err=%v", r.Host, r.RequestURI, err)
			writeProxyError(w, http.StatusBadGateway, "后端 Web 服务连接失败，请检查站点是否正常运行")
		},
	}
	if bruteInfo != nil {
		r = r.WithContext(context.WithValue(r.Context(), bruteContextKey{}, bruteInfo))
	}
	_ = bruteContextKey{}
	proxy.ServeHTTP(w, r)
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

func writeProxyError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>KWAF - 上游连接异常</title></head><body style="font-family:sans-serif;background:#f5f7fa;display:flex;align-items:center;justify-content:center;height:100vh;margin:0"><div style="background:#fff;padding:36px 48px;border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.06);max-width:480px"><h2 style="margin:0 0 12px;color:#1f2937">后端服务暂时不可用 (%d)</h2><p style="color:#4b5563;margin:0">%s</p><p style="color:#9ca3af;font-size:12px;margin-top:20px">KWAF 防护服务本身运行正常，请联系管理员检查后端站点。</p></div></body></html>`, code, html.EscapeString(msg))
}

func renderBlockPage(ip, host, uri string, ruleID int, reason string, banRemainSec int) []byte {
	ruleStr := "无（行为/频率规则）"
	if ruleID > 0 {
		ruleStr = fmt.Sprint(ruleID)
	}
	remStr := ""
	if banRemainSec > 0 {
		remStr = fmt.Sprintf("<div style='margin-top:8px;color:#6b7280;font-size:13px'>预计封禁剩余时间：约 %d 秒</div>", banRemainSec)
	}
	return []byte(fmt.Sprintf(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>请求已被 KWAF 拦截</title></head>
<body style="margin:0;background:#f3f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;color:#1f2937;display:flex;align-items:center;justify-content:center;min-height:100vh">
<div style="background:#fff;border-radius:14px;box-shadow:0 10px 35px rgba(15,23,42,.08);max-width:560px;width:90%%;padding:36px 40px;border-top:5px solid #ef4444">
<div style="font-size:13px;font-weight:700;letter-spacing:1px;color:#ef4444">KWAF SECURITY BLOCKED</div>
<h1 style="margin:10px 0 8px;font-size:24px">请求已被安全策略拦截</h1>
<p style="margin:0 0 22px;color:#4b5563;font-size:14px">%s</p>
<div style="background:#f8fafc;border:1px solid #e5e7eb;border-radius:10px;padding:16px 20px;font-size:13px;line-height:1.9;color:#374151">
<div><b>来源 IP：</b>%s</div>
<div><b>请求地址：</b>%s</div>
<div><b>命中规则：</b>%s</div>
<div><b>拦截时间：</b>%s</div>
</div>%s
<div style="margin-top:22px;color:#9ca3af;font-size:12px">如果您是正常访问，请联系站点管理员将您的 IP 加入白名单，或在 KWAF 中临时切换观察模式。</div>
</div></body></html>`, html.EscapeString(reason), html.EscapeString(ip), html.EscapeString(host+uri), html.EscapeString(ruleStr), time.Now().Format("2006-01-02 15:04:05"), remStr))
}

func writeWAFBlock(w http.ResponseWriter, status int, ip, host, uri string, ruleID int, reason string, banRemain int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-KWAF-Action", "blocked")
	if status == 429 {
		w.Header().Set("Retry-After", "60")
	}
	if status < 400 {
		status = 403
	}
	w.WriteHeader(status)
	_, _ = w.Write(renderBlockPage(ip, host, uri, ruleID, reason, banRemain))
}

func (a *App) addBan(ip string, durSec int, reason, typ string) {
	ip = strings.TrimSpace(ip)
	if a.isWhitelisted(ip) {
		return
	}
	b := a.bans.Add(ip, durSec, reason, typ)
	if b != nil {
		a.events.AddBanStat()
	}
}

func (a *App) autoBanAttackIP(ip string, cfg *Config, ua, host, uri string) {
	if !cfg.AutoBanEnabled || a.abTrack == nil || ip == "" || a.isWhitelisted(ip) {
		return
	}
	count := a.abTrack.Record("ab|"+ip, cfg.AutoBanWindowSec)
	if count < cfg.AutoBanThreshold {
		return
	}
	a.abTrack.Reset("ab|" + ip)
	reason := fmt.Sprintf("智能自动封禁：%d秒内攻击拦截%d次", cfg.AutoBanWindowSec, count)
	a.addBan(ip, cfg.AutoBanSec, reason, "autoban")
	a.events.Add(SecurityEvent{
		IP: ip, Host: host, Method: "AUTO", URI: uri,
		Category: "autoban", Action: "ban", Mode: "block",
		UserAgent: ua, RuleMsg: "触发智能自动封禁（累计攻击超限）",
		Detail: fmt.Sprintf("%d秒内拦截%d次，封禁%d秒", cfg.AutoBanWindowSec, count, cfg.AutoBanSec),
	})
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.events.IncTotal()
	m := a.getMetrics()
	m.requestsTotal.Add(1)
	mw := &metricsResponseWriter{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		code := mw.status
		switch {
		case code == http.StatusTooManyRequests || code == 403:
			m.blockedTotal.Add(1)
		case code == http.StatusRequestEntityTooLarge:
			m.bodyRejected.Add(1)
			m.blockedTotal.Add(1)
		case code >= 200 && code < 400:
			m.allowedTotal.Add(1)
		}
	}()
	w = mw
	r = withRequestBodyCache(r)
	cfg := a.getConfig()
	site := cfg.FindSite(r.Host)
	ip := a.clientIP(r)
	ua := r.UserAgent()

	// PoW 答案校验端点（无状态验签，任何路径域名均可处理）
	if r.URL.Path == "/__kwaf_pow_verify" {
		a.handleBotGuard(w, r, ip, ua)
		return
	}

	// Cloudflare 源站防漏：按 TCP 直连 IP 判断，防止伪造 X-Forwarded-For 绕过
	if cfg.Advanced.CFOnlyEdge {
		directIP := extractIP(r.RemoteAddr)
		isLocal := strings.HasPrefix(directIP, "127.") || directIP == "::1"
		if !isLocal && !a.isWhitelisted(directIP) && !a.getAdv().cfip.IsAllowedEdgeDirectIP(directIP) {
			a.events.Add(SecurityEvent{
				IP: directIP, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "acl", Action: "403", Mode: "block", UserAgent: ua,
				RuleMsg: "非 Cloudflare 节点直连源站拦截", Detail: "开启源站防漏后仅允许 CF 回源 IP 段访问 80/443（TCP 直连 IP 判定）",
			})
			writeWAFBlock(w, 403, directIP, r.Host, r.RequestURI, 0, "请通过 Cloudflare CDN 域名访问本站，禁止直连源站 IP", 0)
			return
		}
	}

	if site == nil || site.Mode == "off" {
		a.events.IncAllowed()
		resetBodyFromCache(r)
		a.proxy.proxyToUpstream(w, r, cfg, site, nil)
		return
	}

	if a.isWhitelisted(ip) {
		a.events.IncAllowed()
		resetBodyFromCache(r)
		a.proxy.proxyToUpstream(w, r, cfg, site, nil)
		return
	}

	// CRIPC 风险 IP 情报库（默认关闭；硬白名单与回环已在其上方豁免）
	crCCWeight := 1
	if crDec := a.getCRIPC().Inspect(a, ip, ua, r.Method, hostOnly(r.Host), r.RequestURI, site.Mode); crDec.Block {
		st := cfg.WebBlockStatus
		if st < 400 || st > 599 {
			st = 403
		}
		writeWAFBlock(w, st, ip, r.Host, r.RequestURI, crDec.RuleID, crDec.Reason, 0)
		return
	} else if crDec.CCWeight > 1 {
		crCCWeight = crDec.CCWeight
	}

	// 蜜饵链接访问与蜜饵凭证使用检测（优先于 CC/CRS）
	if a.handleHoneypotRequest(w, r, ip) {
		return
	}
	// TLS 指纹与 PoW 无感反爬挑战
	if a.handleBotGuard(w, r, ip, ua) {
		return
	}

	aclReject := func(cat, label, detail, blockReason string) bool {
		if site.Mode == "observe" {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: cat, Action: "observe", Mode: "observe",
				RuleMsg: label + "（观察模式）", UserAgent: ua, Detail: detail,
			})
			return false
		}
		a.events.Add(SecurityEvent{
			IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
			Category: cat, Action: "403", Mode: site.Mode,
			RuleMsg: label, UserAgent: ua, Detail: detail,
		})
		writeWAFBlock(w, cfg.WebBlockStatus, ip, r.Host, r.RequestURI, 0, blockReason, 0)
		return true
	}

	if a.isBlocklistedIP(ip) {
		if aclReject("acl", "IP/CIDR 黑名单拦截", "来源 IP 命中黑名单网段", "您的 IP 或所在网段在安全黑名单中") {
			return
		}
	}

	if mHit := matchMethodUpper(r.Method, cfg.BlockMethods); mHit != "" {
		if aclReject("acl", "HTTP 方法管控拦截", "被拦截的请求方法: "+r.Method, "该 HTTP 请求方法已被安全策略禁用") {
			return
		}
	}

	if uaHit := matchSubstrFold(ua, cfg.BlockUAs); uaHit != "" {
		if aclReject("acl", "自定义 UA 黑名单拦截", "User-Agent 命中关键字: "+uaHit, "User-Agent 命中自定义黑名单策略") {
			return
		}
	}

	if uriHit := matchSubstrFold(r.RequestURI, cfg.BlockURIs); uriHit != "" {
		if aclReject("acl", "自定义 URL 拦截规则命中", "URI 命中关键字: "+uriHit, "请求的 URL 命中自定义拦截策略") {
			return
		}
	}

	if b, ok := a.bans.CheckAndHit(ip); ok {
		remain := 0
		if b.ExpiresAt > 0 {
			remain = int(b.ExpiresAt - time.Now().Unix())
		}
		a.events.Add(SecurityEvent{
			IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
			Category: "ban", Action: "ban", Mode: site.Mode,
			RuleMsg: "IP 处于临时封禁名单中", UserAgent: ua, Detail: b.Reason,
		})
		writeWAFBlock(w, http.StatusForbidden, ip, r.Host, r.RequestURI, 0, "您的 IP 当前处于安全封禁期（"+b.Reason+"）", remain)
		return
	}

	if cfg.ChinaOnly || len(cfg.BlockCountries) > 0 {
		gi := a.geo.Lookup(ip)
		geoHit := ""
		if cfg.ChinaOnly && gi.CountryCode != "" && gi.CountryCode != "CN" {
			geoHit = "仅放行中国大陆 IP，当前来源：" + gi.Label
		} else if len(cfg.BlockCountries) > 0 && gi.CountryCode != "" {
			for _, bcc := range cfg.BlockCountries {
				if strings.ToUpper(bcc) == gi.CountryCode {
					geoHit = "命中地区拦截名单，来源：" + gi.Label
					break
				}
			}
		}
		if geoHit != "" {
			if site.Mode == "observe" {
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "geo", Action: "observe", Mode: "observe",
					RuleMsg: "地域访问策略命中（观察模式）", UserAgent: ua, Detail: geoHit,
				})
			} else {
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "geo", Action: "403", Mode: site.Mode,
					RuleMsg: "地域访问限制拦截（GeoIP）", UserAgent: ua, Detail: geoHit,
				})
				writeWAFBlock(w, cfg.WebBlockStatus, ip, r.Host, r.RequestURI, 0, geoHit, 0)
				return
			}
		}
	}

	if cfg.BlockEmptyUA && strings.TrimSpace(ua) == "" {
		if site.Mode == "block" {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "scanner", Action: "403", Mode: site.Mode,
				RuleMsg: "空 User-Agent 恶意请求拦截", UserAgent: ua,
			})
			writeWAFBlock(w, cfg.WebBlockStatus, ip, r.Host, r.RequestURI, 0, "禁止空 User-Agent 自动化请求访问", 0)
			return
		}
	}

	if cfg.CCEnabled {
		hostKey := hostOnly(r.Host)
		allowed, _ := a.limiter.AllowWeighted("cc|"+hostKey+"|"+ip, crCCWeight, cfg.CCMaxRequests, cfg.CCWindowSec)
		if allowed && cfg.CCPerURIEnabled {
			allowed, _ = a.limiter.Allow("ccuri|"+hostKey+"|"+ip+"|"+r.URL.Path, cfg.CCPerURIMax, cfg.CCWindowSec)
		}
		if !allowed {
			if site.Mode == "observe" {
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostKey, Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "cc", Action: "observe", Mode: "observe",
					RuleMsg: "访问频率超出 CC 阈值（观察模式）", UserAgent: ua,
					Detail: fmt.Sprintf("阈值 %d 次/%d 秒", cfg.CCMaxRequests, cfg.CCWindowSec),
				})
			} else if cfg.CCAction == "ban" {
				a.addBan(ip, cfg.CCBanSec, "触发 CC 频率封禁", "cc")
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostKey, Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "cc", Action: "ban", Mode: site.Mode,
					RuleMsg: "触发 CC 防护并临时封禁 IP", UserAgent: ua,
					Detail: fmt.Sprintf("超过 %d/%ds，封禁 %ds", cfg.CCMaxRequests, cfg.CCWindowSec, cfg.CCBanSec),
				})
				writeWAFBlock(w, http.StatusForbidden, ip, r.Host, r.RequestURI, 0, "访问过于频繁，已触发 CC 防护临时封禁", cfg.CCBanSec)
				return
			} else {
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostKey, Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "cc", Action: "429", Mode: site.Mode,
					RuleMsg: "CC 请求频率超限（返回 429）", UserAgent: ua,
					Detail: fmt.Sprintf("超过 %d/%ds", cfg.CCMaxRequests, cfg.CCWindowSec),
				})
				writeWAFBlock(w, http.StatusTooManyRequests, ip, r.Host, r.RequestURI, 0, "请求频率过高，请稍后再试（HTTP 429 限流）", 0)
				return
			}
		}
	}

	if cfg.ScannerBlock {
		lowerUA := strings.ToLower(ua)
		scannerHit := ""
		for _, s := range scannerUAs {
			if strings.Contains(lowerUA, s) {
				scannerHit = s
				break
			}
		}
		if scannerHit != "" {
			act := "403"
			if site.Mode == "observe" {
				act = "observe"
			} else {
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "scanner", Action: act, Mode: site.Mode, RuleMsg: "恶意扫描器特征: " + scannerHit, UserAgent: ua,
				})
				a.autoBanAttackIP(ip, cfg, ua, hostOnly(r.Host), maskURI(r.RequestURI))
				writeWAFBlock(w, cfg.WebBlockStatus, ip, r.Host, r.RequestURI, 0, "禁止自动化攻击/扫描工具访问", 0)
				return
			}
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "scanner", Action: "observe", Mode: "observe", RuleMsg: "恶意扫描器特征（观察）: " + scannerHit, UserAgent: ua,
			})
		}
	}

	// 请求体超限策略：process_partial（默认部分检测）/ reject（直接 413）/ pass_log（放行记日志且跳过 body 检测）
	if cfg.BodyLimitBytes <= 0 {
		cfg.BodyLimitBytes = 1048576
	}
	switch cfg.BodyLimitAction {
	case "reject":
		oversize := r.ContentLength > cfg.BodyLimitBytes
		if !oversize && r.Body != nil && r.Body != http.NoBody {
			_, complete, _ := ensureBodyPrefix(r, cfg.BodyLimitBytes)
			if !complete {
				oversize = true
			}
		}
		if oversize {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "body", Action: "403", Mode: site.Mode, UserAgent: ua,
				RuleMsg: "请求体超过大小限制拦截（413）",
				Detail:  fmt.Sprintf("请求体上限 %d 字节，策略 reject", cfg.BodyLimitBytes),
			})
			resetBodyFromCache(r)
			writeWAFBlock(w, http.StatusRequestEntityTooLarge, ip, r.Host, r.RequestURI, 0, "请求体大小超过安全策略上限", 0)
			return
		}
	case "pass_log":
		oversize := r.ContentLength > cfg.BodyLimitBytes
		if r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody {
			_, complete, _ := ensureBodyPrefix(r, cfg.BodyLimitBytes)
			if !complete {
				oversize = true
			}
		}
		if oversize {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "body", Action: "log", Mode: site.Mode, UserAgent: ua,
				RuleMsg: "请求体超出大小限制（pass_log 放行）",
				Detail:  "已放行完整请求体并跳过请求体规则检测，请确认后端业务确有超大上传需求",
			})
			r = withBodyInspectionSkip(r)
		}
		resetBodyFromCache(r)
	}

	globalTechStacks.observeRequest(hostOnly(r.Host), r)

	// 文件上传深度检测（魔数、双扩展、图片马、压缩炸弹）
	if cfg.Advanced.UploadScanEnabled && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
		if uv := ScanUploadRequest(r, cfg.BodyLimitBytes); uv != nil {
			canaryOK := inCanary(ip, cfg.Advanced.RolloutCanaryPercent)
			shouldBlock := cfg.Advanced.UploadScanBlock && site.Mode == "block" && canaryOK
			act := "observe"
			if shouldBlock {
				act = "403"
			}
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "upload", Action: act, Mode: site.Mode, UserAgent: ua,
				RuleMsg: "上传文件风险检测: " + uv.Rule, Detail: uv.Detail,
			})
			if shouldBlock {
				a.getAdv().ring.AddAttack(r, ip)
				writeWAFBlock(w, cfg.WebBlockStatus, ip, r.Host, r.RequestURI, 0, "上传文件未通过安全检测："+uv.Detail, 0)
				return
			}
		}
	}

	inspectStart := time.Now()
	if allowHit := matchAllowPath(r.URL.Path, cfg.AllowURIs); allowHit != "" {
	} else if res, err := func() (*InspectResult, error) {
		rst, ierr := a.engine.InspectRequest(r, cfg.BodyLimitBytes)
		m.recordInspect(time.Since(inspectStart))
		return rst, ierr
	}(); err != nil {
		log.Printf("[kwafd] 规则检测异常（放行保护业务）: %v", err)
	} else {
		if res.interrupted != nil {
			rid, msg := selectPrimaryBlockRule(res.interrupted.RuleID, res.matches)
			ids := []int{}
			for _, m := range res.matches {
				ids = append(ids, m.RuleID)
			}
			if site.Mode == "observe" {
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "web", Action: "observe", Mode: "observe",
					RuleID: rid, RuleIDs: ids, RuleMsg: msg, UserAgent: ua,
					Detail: "拦截模式下将返回 " + fmt.Sprint(cfg.WebBlockStatus),
				})
				res.Close()
				a.events.IncAllowed()
				resetBodyFromCache(r)
				a.proxy.proxyToUpstream(w, r, cfg, site, nil)
				return
			}
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "web", Action: "403", Mode: site.Mode,
				RuleID: rid, RuleIDs: ids, RuleMsg: msg, UserAgent: ua,
			})
			a.getAdv().ring.AddAttack(r, ip)
			res.Close()
			a.autoBanAttackIP(ip, cfg, ua, hostOnly(r.Host), maskURI(r.RequestURI))
			writeWAFBlock(w, cfg.WebBlockStatus, ip, r.Host, r.RequestURI, rid, msg, 0)
			return
		}
		logIDs := []int{}
		firstLogMsg := ""
		firstLogID := 0
		for _, m := range res.matches {
			logIDs = append(logIDs, m.RuleID)
			if firstLogID == 0 {
				firstLogID = m.RuleID
				firstLogMsg = m.Msg
			}
		}
		res.Close()
		if len(logIDs) > 0 {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "web", Action: "log", Mode: site.Mode,
				RuleID: firstLogID, RuleIDs: logIDs, RuleMsg: firstLogMsg, UserAgent: ua,
				Detail: "命中非阻断/记录级规则",
			})
		} else {
			a.events.IncAllowed()
		}
	}

	var bInfo *bruteRequestInfo
	if cfg.BruteEnabled && r.Method == http.MethodPost {
		pathLower := strings.ToLower(r.URL.Path)
		for _, bp := range cfg.BrutePaths {
			bp = strings.ToLower(strings.TrimSpace(bp))
			if bp != "" && (pathLower == bp || strings.HasPrefix(pathLower, strings.TrimSuffix(bp, "*")) && strings.HasSuffix(bp, "*")) {
				bInfo = &bruteRequestInfo{
					ip: ip, host: hostOnly(r.Host), siteName: site.Name,
					siteMode: site.Mode, cfg: cfg,
				}
				break
			}
		}
	}

	// API 参数画像：提取参数做异常比对（学习在回源返回正常 2xx/3xx 后由 ModifyResponse 执行）
	if cfg.Advanced.ParamProfileEnabled {
		var bodyStr string
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			ct := strings.ToLower(r.Header.Get("Content-Type"))
			if strings.Contains(ct, "application/json") || strings.Contains(ct, "application/x-www-form-urlencoded") {
				bodyStr = readBodyPreview(r, 256*1024)
			}
		}
		pParams := extractRequestParams(r, []byte(bodyStr))
		if len(pParams) > 0 {
			if reasons := a.getAdv().prof.Check(hostOnly(r.Host), r.URL.Path, pParams, cfg.Advanced); len(reasons) > 0 {
				canaryOK := inCanary(ip, cfg.Advanced.RolloutCanaryPercent)
				blockNow := cfg.Advanced.ParamProfileBlock && site.Mode == "block" && canaryOK
				act := "observe"
				if blockNow {
					act = "403"
				}
				a.events.Add(SecurityEvent{
					IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "param_profile", Action: act, Mode: site.Mode, UserAgent: ua,
					RuleMsg: "API 参数画像异常（0day 语义检测）", Detail: strings.Join(reasons, "; "),
				})
				if blockNow {
					writeWAFBlock(w, cfg.WebBlockStatus, ip, r.Host, r.RequestURI, 0, "请求参数未通过参数画像安全校验", 0)
					return
				}
			}
			r = r.WithContext(context.WithValue(r.Context(), paramLearnCtxKey{}, &paramLearnMeta{
				host: hostOnly(r.Host), path: r.URL.Path, params: pParams,
			}))
		}
	}

	if r.Context().Value(bodySkipCtxKey{}) == nil {
		// 主规则盒放行后，执行影子规则评估（只记录“若开启拦截会怎样”，绝不影响线上流量）
		if cfg.ShadowEnabled || cfgNeedsShadowBox(cfg) {
			a.runShadowEvaluation(r, cfg)
		}
	}

	a.getAdv().ring.AddAllowed(r, ip, true)
	resetBodyFromCache(r)
	a.proxy.proxyToUpstream(w, r, cfg, site, bInfo)
}

// selectPrimaryBlockRule 当阻断由 CRS 异常评分汇总规则（949110 等）触发时，优先归因到首个实质性攻击规则，
// 避免日志与误报统计里所有阻断都只显示 949110（异常评分超限）而看不出具体攻击类型。
func selectPrimaryBlockRule(interruptID int, matches []RuleMatch) (int, string) {
	rid := interruptID
	msg := "WAF 规则命中"
	foundMsg := false
	for _, m := range matches {
		if m.RuleID == rid && m.Msg != "" {
			msg = m.Msg
			foundMsg = true
			break
		}
	}
	if !foundMsg && msg == "" {
		msg = "WAF 规则命中"
	}
	isEvalRule := rid == 949110 || rid == 949111 || rid == 949116 || isNoiseRuleID(rid)
	if isEvalRule {
		for _, m := range matches {
			if m.RuleID <= 0 || m.RuleID == rid || m.RuleID == 949110 || m.RuleID == 949111 || m.RuleID == 949116 || isNoiseRuleID(m.RuleID) {
				continue
			}
			mmsg := m.Msg
			if mmsg == "" {
				mmsg = msg
			}
			return m.RuleID, mmsg
		}
	}
	if rid == 0 {
		for _, m := range matches {
			if m.RuleID > 0 && !isNoiseRuleID(m.RuleID) {
				return m.RuleID, m.Msg
			}
		}
	}
	return rid, msg
}

func (a *App) clientIP(r *http.Request) string {
	direct := extractIP(r.RemoteAddr)
	a.prefixMu.RLock()
	trusted := a.trustedPrefixes
	a.prefixMu.RUnlock()
	if !ipAllowedByPrefixes(direct, trusted) {
		return direct
	}
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded == "" {
		return direct
	}
	parts := strings.Split(forwarded, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(parts[i])
		addr, err := netip.ParseAddr(p)
		if err != nil {
			return direct
		}
		addr = addr.Unmap()
		if ipAllowedByPrefixes(addr.String(), trusted) {
			continue
		}
		return addr.String()
	}
	return direct
}

func (a *App) isWhitelisted(ipStr string) bool {
	if isLoopbackIP(ipStr) {
		return true
	}
	a.prefixMu.RLock()
	prefixes := a.prefixes
	a.prefixMu.RUnlock()
	return ipAllowedByPrefixes(ipStr, prefixes)
}

func jsonResponse(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func parseIPNetwork(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	return a, err == nil
}
