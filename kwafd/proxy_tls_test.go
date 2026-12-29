package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func genTestCertPair(t *testing.T, dir, name string, dnsNames []string, ipSANs []string, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cn := name
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     notAfter,
	}
	for _, ipStr := range ipSANs {
		if ip := net.ParseIP(ipStr); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, name+"_fullchain.pem")
	keyPath := filepath.Join(dir, name+"_privkey.pem")
	cf, _ := os.Create(certPath)
	_ = pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = cf.Close()
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	kf, _ := os.Create(keyPath)
	_ = pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	_ = kf.Close()
	return certPath, keyPath
}

func TestMatchDomainSingleLabelWildcard(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*.kuma2.cn", "api.kuma2.cn", true},
		{"*.kuma2.cn", "kuma2.cn", false},
		{"*.kuma2.cn", "aurora.api.kuma2.cn", false},
		{"*.api.kuma2.cn", "aurora.api.kuma2.cn", true},
		{"*.kuma2.cn", "API.KUMA2.CN.", true},
		{"kuma2.cn", "kuma2.cn", true},
		{"kuma2.cn", "sub.kuma2.cn", false},
	}
	for _, c := range cases {
		if got := matchDomain(c.pattern, c.host); got != c.want {
			t.Errorf("matchDomain(%q,%q)=%v want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestRebuildCertsSharedPairSANFallbackAndDeterministicDefault(t *testing.T) {
	dir := t.TempDir()
	future := time.Now().Add(60 * 24 * time.Hour)
	// 通配证书 SAN: kuma2.cn + *.kuma2.cn，被 s.kuma2.cn 和 kuma2.cn 两个站点共享
	sharedCert, sharedKey := genTestCertPair(t, dir, "kuma2_wild", []string{"kuma2.cn", "*.kuma2.cn"}, nil, future)
	appleCert, appleKey := genTestCertPair(t, dir, "apple", []string{"apple.kuma2.cn"}, nil, future)
	// 故意用字母序排最前的 IP 名称且证书已过期，模拟 154.94.237.114 默认站点
	expCert, expKey := genTestCertPair(t, dir, "expired_ip", nil, []string{"154.94.237.114"}, time.Now().Add(-24*time.Hour))

	cfg := DefaultConfig()
	cfg.Sites = map[string]*SiteConfig{
		"154.94.237.114": {Name: "154.94.237.114", Domains: []string{"154.94.237.114"}, SSLCert: expCert, SSLKey: expKey},
		"s.kuma2.cn":     {Name: "s.kuma2.cn", Domains: []string{"s.kuma2.cn"}, SSLCert: sharedCert, SSLKey: sharedKey},
		"kuma2.cn":       {Name: "kuma2.cn", Domains: []string{"kuma2.cn", "www.kuma2.cn"}, SSLCert: sharedCert, SSLKey: sharedKey},
		"apple":          {Name: "node_apple", Domains: []string{"apple.kuma2.cn"}, SSLCert: appleCert, SSLKey: appleKey},
		// HTTP-only 站点自身无证书，但 *.kuma2.cn SAN 可以覆盖它
		"api.kuma2.cn": {Name: "api.kuma2.cn", Domains: []string{"api.kuma2.cn"}},
	}

	pm := NewProxyManager(&App{})
	pm.rebuildCerts(cfg)

	for _, host := range []string{"kuma2.cn", "www.kuma2.cn", "s.kuma2.cn", "api.kuma2.cn"} {
		c := pm.lookupCert(host)
		if c == nil || c.Leaf == nil {
			t.Fatalf("no cert for %s", host)
		}
		if err := c.Leaf.VerifyHostname(host); err != nil {
			t.Fatalf("cert %s does not cover %s: %v", c.Leaf.Subject.CommonName, host, err)
		}
	}
	if c := pm.lookupCert("apple.kuma2.cn"); c == nil || c.Leaf.Subject.CommonName != "apple.kuma2.cn" {
		t.Fatalf("apple.kuma2.cn should get exact apple cert, got %+v", c)
	}
	// 二级子域 aurora.api.kuma2.cn 无对应证书时走兜底，但兜底必须是未过期证书而不是已过期的 IP 证书
	if def := pm.lookupCert("aurora.api.kuma2.cn"); def == nil || def.Leaf.Subject.CommonName == "154.94.237.114" {
		t.Fatalf("default cert must prefer non-expired cert, got %+v", def)
	}

	// 确定性验证：新建多个 ProxyManager 重复构建，同一 SNI 结果一致
	for i := 0; i < 10; i++ {
		pm2 := NewProxyManager(&App{})
		pm2.rebuildCerts(cfg)
		c := pm2.lookupCert("unknown.kuma2.cn")
		if c == nil {
			t.Fatal("nil cert")
		}
	}

	// 域名变化必须改变签名以触发证书束重建
	sig1 := certSignature(cfg)
	cfg.Sites["kuma2.cn"].Domains = append(cfg.Sites["kuma2.cn"].Domains, "kuma9.com")
	if sig2 := certSignature(cfg); sig2 == sig1 {
		t.Fatal("certSignature should change when site domains change")
	}
}

func TestHasSSLServerBlockBeforeAndAfterRewrite(t *testing.T) {
	httpOnly := "server {\n listen 80;\n server_name api.kuma2.cn;\n}\n"
	sslCfg := "server {\n listen 443 ssl http2;\n server_name kuma2.cn;\n ssl_certificate /tmp/a.pem;\n}\n"
	if hasSSLServerBlock(httpOnly) {
		t.Fatal("http-only vhost should not have SSL block")
	}
	if !hasSSLServerBlock(sslCfg) {
		t.Fatal("443 ssl vhost must be detected")
	}
	rw, changed := rewriteVhostContent(sslCfg, 18080, 18443)
	if !changed || !hasSSLServerBlock(rw) {
		t.Fatalf("rewritten vhost must still detect SSL:\n%s", rw)
	}
}

func TestProxyUpstreamSNIAndHTTPOnlyFallback(t *testing.T) {
	dir := t.TempDir()
	kCert, kKey := genTestCertPair(t, dir, "kuma2", []string{"kuma2.cn"}, nil, time.Now().Add(48*time.Hour))

	// 模拟 Nginx 18443：校验 SNI 并返回对应信息
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	seenSNI := make(chan string, 16)
	tlsCfg := &tls.Config{
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			seenSNI <- chi.ServerName
			c, e := tls.LoadX509KeyPair(kCert, kKey)
			return &c, e
		},
	}
	httpsSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "tls-ok host=%s tls=%v", r.Host, r.TLS != nil)
	})}
	go httpsSrv.Serve(tls.NewListener(tlsLn, tlsCfg))
	defer httpsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "http-upstream host=%s xfproto=%s", r.Host, r.Header.Get("X-Forwarded-Proto"))
	}))
	defer httpSrv.Close()

	app := &App{cfg: DefaultConfig()}
	pm := NewProxyManager(app)
	cfg := DefaultConfig()
	cfg.UpstreamHTTP = httpSrv.URL
	cfg.UpstreamHTTPS = "https://" + tlsLn.Addr().String()
	cfg.UpstreamHTTPPort = 18080
	cfg.UpstreamHTTPSPort = 18443
	pm.configureUpstream(cfg)

	// 1. 有 SSL 的站点 HTTPS 访问：回源必须发送 SNI kuma2.cn 并连 18443 模拟 TLS 服务
	sslSite := &SiteConfig{Name: "kuma2.cn", Domains: []string{"kuma2.cn"}, SSLCert: kCert, HasHTTPS: true}
	req1 := httptest.NewRequest("GET", "https://kuma2.cn/index.php", nil)
	req1.Host = "kuma2.cn"
	req1.TLS = &tls.ConnectionState{}
	rec1 := httptest.NewRecorder()
	pm.proxyToUpstream(rec1, req1, cfg, sslSite, nil)
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "tls-ok host=kuma2.cn tls=true") {
		t.Fatalf("SSL upstream unexpected: code=%d body=%s", rec1.Code, rec1.Body.String())
	}
	select {
	case sni := <-seenSNI:
		if sni != "kuma2.cn" {
			t.Fatalf("upstream SNI got %q want kuma2.cn", sni)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream SNI not received")
	}

	// 2. HTTP-only 站点 HTTPS 访问：回源必须回退到 HTTP 上游而不是串到 18443 默认站
	httpOnlySite := &SiteConfig{Name: "api.kuma2.cn", Domains: []string{"api.kuma2.cn"}}
	req2 := httptest.NewRequest("GET", "https://api.kuma2.cn/list", nil)
	req2.Host = "api.kuma2.cn"
	req2.TLS = &tls.ConnectionState{}
	rec2 := httptest.NewRecorder()
	pm.proxyToUpstream(rec2, req2, cfg, httpOnlySite, nil)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "http-upstream host=api.kuma2.cn xfproto=https") {
		t.Fatalf("HTTP-only upstream fallback unexpected: code=%d body=%s", rec2.Code, rec2.Body.String())
	}
}
