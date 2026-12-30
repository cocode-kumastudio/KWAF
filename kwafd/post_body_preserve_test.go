package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHoneypotEnabledPostBodyPreserved 回归测试：
// 开启蜜饵（HoneypotEnabled=true）后，正常 POST 表单/JSON 请求体必须完整到达后端（不得 502），
// 同时 POST 正文中的攻击载荷仍必须被 CRS 规则正常拦截（不得因蜜饵预读绕过规则）。
func TestHoneypotEnabledPostBodyPreserved(t *testing.T) {
	setupMiniCRS(t)

	var backendHits atomic.Int32
	var lastBody atomic.Value
	lastBody.Store("")

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><body>OK normal page</body></html>"))
	}))
	defer backend.Close()

	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.ProxyEnabled = true
	cfg.UpstreamHTTP = u.Scheme + "://" + u.Host
	cfg.Whitelist = []string{"127.0.0.0/8", "::1/128"}
	cfg.CCEnabled = false
	cfg.AutoBanEnabled = false
	cfg.CRSParanoiaLevel = 1
	cfg.Advanced.HoneypotEnabled = true
	cfg.Advanced.UploadScanEnabled = true
	cfg.Advanced.UploadScanBlock = true
	cfg.Advanced.ParamProfileEnabled = true
	cfg.Advanced.ParamProfileBlock = true
	cfg.Advanced.ResponseGuardEnabled = true
	cfg.Sites = map[string]*SiteConfig{
		"lab.example.com": {
			Name: "lab.example.com", Domains: []string{"lab.example.com"},
			Mode: "block", VhostFile: filepath.Join(t.TempDir(), "vhost.conf"),
			UpstreamHTTP: cfg.UpstreamHTTP,
		},
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}

	box, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatalf("buildWAFBox failed: %v", err)
	}

	tmpDir := t.TempDir()
	el := NewEventLog(tmpDir, filepath.Join(tmpDir, "data"))
	geo := NewGeoLocator(filepath.Join(tmpDir, "missing.mmdb"))
	el.SetGeo(geo)

	prefixes, _ := compilePrefixes(cfg.Whitelist)
	a := &App{
		cfg:       cfg,
		engine:    NewEngineManager(),
		bans:      NewBanManager(filepath.Join(tmpDir, "bans.json")),
		limiter:   NewRateLimiter(),
		brute:     NewBruteTracker(),
		abTrack:   NewBruteTracker(),
		geo:       geo,
		events:    el,
		nginx:     NewNginxManager(),
		prefixes:  prefixes,
		startTime: time.Now(),
	}
	a.engine.Swap(box)
	a.proxy = NewProxyManager(a)
	a.proxy.configureUpstream(cfg)
	a.getAdv()

	doPost := func(path, ct, body string) (int, string) {
		req := httptest.NewRequest("POST", "http://lab.example.com"+path, strings.NewReader(body))
		req.Host = "lab.example.com"
		req.RemoteAddr = "198.51.100.99:45678" // 非白名单 IP，强制走完整 WAF 流程
		req.Header.Set("Content-Type", ct)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// 1. 正常 urlencoded 表单 POST：必须完整到达后端并返回 200（旧代码此处返回 502）
	normalForm := "username=admin&password=KwafLab%402026"
	code, out := doPost("/login.php", "application/x-www-form-urlencoded", normalForm)
	if code != 200 {
		t.Fatalf("normal POST form should return 200, got %d body=%s", code, out)
	}
	if got := lastBody.Load().(string); got != normalForm {
		t.Fatalf("backend received body mismatch: got %q want %q", got, normalForm)
	}

	// 2. 正常 JSON POST：同样必须完整透传
	jsonBody := `{"username":"admin","memo":"hello world"}`
	code, out = doPost("/api/save", "application/json", jsonBody)
	if code != 200 {
		t.Fatalf("normal POST json should return 200, got %d body=%s", code, out)
	}
	if got := lastBody.Load().(string); got != jsonBody {
		t.Fatalf("backend received json body mismatch: got %q want %q", got, jsonBody)
	}

	// 3. POST 正文携带命令注入（命中 mini CRS ARGS:cmd 规则 930103）：必须被拦截 403 且不得到达后端
	before := backendHits.Load()
	attackBody := "note=hi&cmd=" + url.QueryEscape("id")
	code, _ = doPost("/submit", "application/x-www-form-urlencoded", attackBody)
	if code != 403 {
		t.Fatalf("POST body cmd=id must be blocked by WAF (403), got %d", code)
	}
	if after := backendHits.Load(); after != before {
		t.Fatalf("blocked attack request must not reach backend (before=%d after=%d)", before, after)
	}

	// 4. 蜜饵凭证 POST 仍需被蜜饵模块捕获并封禁（证明改用缓存读取后蜜饵凭证检测依然生效）
	hpUser, hpPass := a.honeyCredentials("lab.example.com", time.Now().Unix()/(6*3600))
	credForm := url.Values{"username": {hpUser}, "password": {hpPass}}.Encode()
	code, _ = doPost("/login.php", "application/x-www-form-urlencoded", credForm)
	if code == 200 {
		t.Fatalf("honeypot credential POST should still be caught, got code=%d", code)
	}
}
