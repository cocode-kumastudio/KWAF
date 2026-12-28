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

type certBundle struct {
	certs       map[string]*tls.Certificate
	defaultCert *tls.Certificate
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
	upstreamTx   *http.Transport
	tlsInsecure  bool
	caFile       string
}

func NewProxyManager(app *App) *ProxyManager {
	pm := &ProxyManager{app: app}
	pm.configureUpstream(DefaultConfig())
	pm.bundle.Store(&certBundle{certs: map[string]*tls.Certificate{}})
	return pm
}

func (pm *ProxyManager) configureUpstream(cfg *Config) {
	if pm.upstreamTx != nil && pm.tlsInsecure == cfg.UpstreamTLSInsecure && pm.caFile == cfg.UpstreamCAFile {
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
	pm.upstreamTx = &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		TLSClientConfig:       tlsCfg,
	}
	pm.tlsInsecure = cfg.UpstreamTLSInsecure
	pm.caFile = cfg.UpstreamCAFile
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
		"listening":       pm.http != nil || pm.https != nil,
		"http_listener":   pm.runningHTTP,
		"https_listener":  pm.runningHTTPS,
		"cert_hosts":      certHosts,
	}
}

func certSignature(cfg *Config) string {
	var sb strings.Builder
	keys := make([]string, 0, len(cfg.Sites))
	for k := range cfg.Sites {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := cfg.Sites[k]
		if s == nil || s.SSLCert == "" || s.SSLKey == "" {
			continue
		}
		for _, p := range []string{s.SSLCert, s.SSLKey} {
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

func (pm *ProxyManager) rebuildCerts(cfg *Config) {
	sig := certSignature(cfg)
	if cur := pm.bundle.Load(); cur != nil && cur.sig == sig {
		return
	}
	newCerts := map[string]*tls.Certificate{}
	var first *tls.Certificate
	seenPair := map[string]bool{}
	for _, s := range cfg.Sites {
		if s.SSLCert == "" || s.SSLKey == "" {
			continue
		}
		key := s.SSLCert + "|" + s.SSLKey
		if seenPair[key] {
			continue
		}
		seenPair[key] = true
		cert, err := tls.LoadX509KeyPair(s.SSLCert, s.SSLKey)
		if err != nil {
			log.Printf("[kwafd] 加载站点证书失败 %s: %v", s.Name, err)
			continue
		}
		if first == nil {
			first = &cert
		}
		for _, d := range s.Domains {
			d = strings.ToLower(d)
			newCerts[d] = &cert
		}
		if len(s.Domains) == 0 {
			if cn := cert.Leaf; cn != nil {
				newCerts[strings.ToLower(cn.Subject.CommonName)] = &cert
			}
		}
	}
	pm.bundle.Store(&certBundle{certs: newCerts, defaultCert: first, sig: sig})
}

func (pm *ProxyManager) getCertificate(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	b := pm.bundle.Load()
	if b == nil {
		return nil, errors.New("没有可用 SSL 证书")
	}
	name := strings.ToLower(chi.ServerName)
	if c, ok := b.certs[name]; ok {
		return c, nil
	}
	for pattern, c := range b.certs {
		if matchDomain(pattern, name) {
			return c, nil
		}
	}
	if b.defaultCert != nil {
		return b.defaultCert, nil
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
			}
			pm.https = srv
			pm.lnS = ln
			pm.runningHTTPS = wantHTTPS
			go func() {
				if err := srv.Serve(tls.NewListener(ln, tlsCfg)); err != nil && err != http.ErrServerClosed {
					log.Printf("[kwafd] HTTPS 服务退出: %v", err)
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
	pm.runningHTTP = ""
	pm.runningHTTPS = ""
}

func (pm *ProxyManager) proxyToUpstream(w http.ResponseWriter, r *http.Request, cfg *Config, site *SiteConfig, bruteInfo *bruteRequestInfo) {
	upstream := cfg.UpstreamHTTP
	if r.TLS != nil {
		upstream = cfg.UpstreamHTTPS
	}
	if site != nil {
		if r.TLS != nil && site.UpstreamHTTPS != "" {
			upstream = site.UpstreamHTTPS
		} else if r.TLS == nil && site.UpstreamHTTP != "" {
			upstream = site.UpstreamHTTP
		}
	}
	target, err := url.Parse(upstream)
	if err != nil || target.Host == "" {
		writeProxyError(w, http.StatusBadGateway, "上游地址配置无效: "+upstream)
		return
	}
	incomingScheme := "http"
	if r.TLS != nil {
		incomingScheme = "https"
	}

	pm.mu.Lock()
	tx := pm.upstreamTx
	pm.mu.Unlock()
	proxy := &httputil.ReverseProxy{
		Transport: tx,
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
			if bruteInfo != nil {
				req.Header.Set("Accept-Encoding", "identity")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			loc := resp.Header.Get("Location")
			if loc != "" {
				loc = strings.ReplaceAll(loc, fmt.Sprintf(":%d", cfg.UpstreamHTTPPort), "")
				loc = strings.ReplaceAll(loc, fmt.Sprintf(":%d", cfg.UpstreamHTTPSPort), "")
				loc = strings.ReplaceAll(loc, "127.0.0.1", hostOnly(r.Host))
				resp.Header.Set("Location", loc)
			}
			if bruteInfo == nil {
				return nil
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			resp.Body.Close()
			if err != nil {
				resp.Body = io.NopCloser(bytes.NewReader(b))
				resp.ContentLength = int64(len(b))
				return nil
			}
			resp.Body = io.NopCloser(bytes.NewReader(b))
			resp.ContentLength = int64(len(b))
			resp.Header.Set("Content-Length", fmt.Sprint(len(b)))
			resp.Header.Del("Content-Encoding")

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
			if !failed {
				return nil
			}
			count := pm.app.brute.Record(bruteInfo.ip+"|"+bruteInfo.host, bruteInfo.cfg.BruteWindowSec)
			if count < bruteInfo.cfg.BruteMaxFail {
				return nil
			}
			if bruteInfo.siteMode == "observe" {
				pm.app.events.Add(SecurityEvent{
					IP: bruteInfo.ip, Host: bruteInfo.host, Method: r.Method, URI: maskURI(r.RequestURI),
					Category: "brute", Action: "observe", Mode: "observe",
					UserAgent: r.UserAgent(),
					RuleMsg: "登录失败频率超限（观察模式）",
					Detail:  fmt.Sprintf("窗口内累计失败 %d 次，观察模式仅记录未封禁", count),
				})
				return nil
			}
			banSec := bruteInfo.cfg.BruteBanSec
			pm.app.addBan(bruteInfo.ip, banSec, fmt.Sprintf("登录爆破：%d秒内失败%d次", bruteInfo.cfg.BruteWindowSec, count), "brute")
			pm.app.events.Add(SecurityEvent{
				IP: bruteInfo.ip, Host: bruteInfo.host, Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "brute", Action: "ban", Mode: bruteInfo.siteMode,
				UserAgent: r.UserAgent(),
				RuleMsg: "触发登录爆破防护，自动临时封 IP",
				Detail:  fmt.Sprintf("累计失败 %d 次，封禁 %d 秒", count, banSec),
			})
			body := renderBlockPage(bruteInfo.ip, r.Host, r.URL.Path, 0, "触发登录爆破防护，IP 已被临时封禁", banSec)
			resp.StatusCode = http.StatusForbidden
			resp.Status = "403 Forbidden"
			resp.Header.Set("Content-Type", "text/html; charset=utf-8")
			resp.Header.Del("Content-Encoding")
			resp.ContentLength = int64(len(body))
			resp.Header.Set("Content-Length", fmt.Sprint(len(body)))
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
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
	cfg := a.getConfig()
	site := cfg.FindSite(r.Host)
	ip := a.clientIP(r)
	ua := r.UserAgent()

	if site == nil || site.Mode == "off" {
		a.events.IncAllowed()
		a.proxy.proxyToUpstream(w, r, cfg, site, nil)
		return
	}

	if a.isWhitelisted(ip) {
		a.events.IncAllowed()
		a.proxy.proxyToUpstream(w, r, cfg, site, nil)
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
		allowed, _ := a.limiter.Allow("cc|"+hostKey+"|"+ip, cfg.CCMaxRequests, cfg.CCWindowSec)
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

	if allowHit := matchAllowPath(r.URL.Path, cfg.AllowURIs); allowHit != "" {
	} else if res, err := a.engine.InspectRequest(r, cfg.BodyLimitBytes); err != nil {
		log.Printf("[kwafd] 规则检测异常（放行保护业务）: %v", err)
	} else {
		if res.interrupted != nil {
			rid := res.interrupted.RuleID
			msg := "WAF 规则命中"
			ids := []int{}
			for _, m := range res.matches {
				ids = append(ids, m.RuleID)
				if m.RuleID == rid || (rid == 0 && m.RuleID > 0) {
					msg = m.Msg
					if rid == 0 {
						rid = m.RuleID
					}
				}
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
				a.proxy.proxyToUpstream(w, r, cfg, site, nil)
				return
			}
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "web", Action: "403", Mode: site.Mode,
				RuleID: rid, RuleIDs: ids, RuleMsg: msg, UserAgent: ua,
			})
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

	a.proxy.proxyToUpstream(w, r, cfg, site, bInfo)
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
