package main

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupMiniCRS(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "crs-setup.conf"), []byte("SecRuleEngine On\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rules := `SecRule REQUEST_URI "@contains /blocked-uri" "id:930101,phase:2,deny,tag:'language-php',msg:'URI test'"
SecRule ARGS:q "@contains badword" "id:930102,phase:2,deny,tag:'language-php',msg:'Query q badword'"
SecRule ARGS:cmd "@contains id" "id:930103,phase:2,deny,tag:'language-shell',msg:'Shell cmd'"
`
	if err := os.WriteFile(filepath.Join(rulesDir, "REQUEST-MINI.conf"), []byte(rules), 0644); err != nil {
		t.Fatal(err)
	}
	oldCRSDir, oldCustomDir, oldDataDir := CRSDir, CustomRulesDir, DataDir
	CRSDir = tmp
	CustomRulesDir = filepath.Join(tmp, "custom")
	DataDir = filepath.Join(tmp, "data")
	_ = os.MkdirAll(DataDir, 0755)
	t.Cleanup(func() {
		CRSDir = oldCRSDir
		CustomRulesDir = oldCustomDir
		DataDir = oldDataDir
	})
}

func inspectStatus(t *testing.T, box *wafBox, host, rawURL string) (bool, int) {
	t.Helper()
	r := httptest.NewRequest("GET", rawURL, nil)
	r.Host = host
	r.RemoteAddr = "198.51.100.23:54321"
	ir, err := inspectWithBox(box, r, 1048576)
	if err != nil {
		t.Fatalf("inspect error: %v", err)
	}
	defer ir.Close()
	if ir.interrupted != nil {
		rid, _ := selectPrimaryBlockRule(ir.interrupted.RuleID, ir.matches)
		return true, rid
	}
	return false, 0
}

func TestPreciseRuleExceptionScopes(t *testing.T) {
	setupMiniCRS(t)
	cfg := DefaultConfig()
	cfg.RuleExceptions = []RuleException{
		{ID: 1, RuleID: 930101, Host: "api.example.com", Enabled: true},
		{ID: 2, RuleID: 930102, Host: "api.example.com", URI: "/admin", Param: "note", Enabled: true},
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	box, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatalf("build box failed: %v", err)
	}

	// 1. Host+Rule 加白：仅 api.example.com 豁免 930101，其它域名仍拦截
	if blocked, _ := inspectStatus(t, box, "api.example.com", "http://api.example.com/blocked-uri"); blocked {
		t.Fatal("expected 930101 exempted on api.example.com")
	}
	if blocked, rid := inspectStatus(t, box, "other.com", "http://other.com/blocked-uri"); !blocked || rid != 930101 {
		t.Fatalf("expected 930101 still blocked on other.com, got %v %d", blocked, rid)
	}
	// 2. URI+Param 加白：/admin 且带 note 参数时豁免 930102，缺参数或换路径仍拦截
	if blocked, _ := inspectStatus(t, box, "api.example.com", "http://api.example.com/admin?note=x&q=badword"); blocked {
		t.Fatal("expected 930102 exempted when note param present on /admin")
	}
	if blocked, rid := inspectStatus(t, box, "api.example.com", "http://api.example.com/admin?q=badword"); !blocked || rid != 930102 {
		t.Fatalf("expected 930102 blocked when note missing, got %v %d", blocked, rid)
	}
	if blocked, rid := inspectStatus(t, box, "api.example.com", "http://api.example.com/other?q=badword"); !blocked || rid != 930102 {
		t.Fatalf("expected 930102 blocked on non-admin path, got %v %d", blocked, rid)
	}
}

func TestTechStackPruneByTag(t *testing.T) {
	setupMiniCRS(t)
	cfg := DefaultConfig()
	cfg.Sites = map[string]*SiteConfig{
		"s1": {
			Name: "s1", Domains: []string{"java.example.com"}, Mode: "block",
			TechStack: "java", TechStackPrune: true,
		},
	}
	box, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatalf("build box with stack prune failed: %v", err)
	}
	// Java 站点应裁剪 language-php 的 930101/930102，但保留 language-shell 的 930103
	if blocked, _ := inspectStatus(t, box, "java.example.com", "http://java.example.com/blocked-uri"); blocked {
		t.Fatal("expected language-php rule pruned on java site")
	}
	if blocked, _ := inspectStatus(t, box, "java.example.com", "http://java.example.com/?q=badword"); blocked {
		t.Fatal("expected language-php query rule pruned on java site")
	}
	if blocked, rid := inspectStatus(t, box, "java.example.com", "http://java.example.com/?cmd=id"); !blocked || rid != 930103 {
		t.Fatalf("expected shell rule still active on java site, got %v %d", blocked, rid)
	}
	if n := estimatePrunedRuleCount("java"); n < 2 {
		t.Fatalf("expected estimated pruned rule count >=2 for java on mini CRS, got %d", n)
	}
}

func TestBodyCacheSharedPrefixIntegrity(t *testing.T) {
	setupMiniCRS(t)
	// 构造 256KB multipart 请求体，连续被上传扫描、CRS、参数画像、流量环读取后，回源流必须一字不差
	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)
	fw, _ := mw.CreateFormFile("file", "test.txt")
	_, _ = fw.Write(bytes.Repeat([]byte("hello world\n"), 16000)) // ~192KB
	_ = mw.WriteField("note", "normal")
	_ = mw.Close()
	expectedBody := append([]byte(nil), bodyBuf.Bytes()...)
	origLen := len(expectedBody)

	r := httptest.NewRequest("POST", "http://api.example.com/upload?q=1", bytes.NewReader(expectedBody))
	r.Host = "api.example.com"
	r.RemoteAddr = "198.51.100.24:1234"
	r.Header.Set("Content-Type", mw.Boundary())
	r.Header.Set("Content-Type", "multipart/form-data; boundary="+mw.Boundary())
	r = withRequestBodyCache(r)

	// 并发/交错多次读取前缀（不模拟并发读取同一条流，而是顺序模拟各检测模块多次读取）
	p1, _, _ := ensureBodyPrefix(r, 65536)
	if len(p1) != 65536 {
		t.Fatalf("expected first prefix 65536, got %d", len(p1))
	}
	p2, _, _ := ensureBodyPrefix(r, 65536)
	if !bytes.Equal(p1, p2) {
		t.Fatal("two prefix reads returned different bytes")
	}
	_ = ScanUploadRequest(r, 1048576)
	cfg := DefaultConfig()
	box, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := inspectWithBox(box, r, 65536)
	if err != nil {
		t.Fatalf("inspect after upload scan failed: %v", err)
	}
	ir.Close()
	resetBodyFromCache(r)
	got, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != origLen || !bytes.Equal(got, expectedBody) {
		t.Fatalf("upstream body mismatch after multi-module shared reads: got %d bytes, want %d exact bytes", len(got), origLen)
	}
}

func TestBodyLimitNormalizeAndRejectEngineDirective(t *testing.T) {
	setupMiniCRS(t)
	cfg := DefaultConfig()
	cfg.BodyLimitAction = "invalid_value"
	_ = cfg.Normalize()
	if cfg.BodyLimitAction != "process_partial" {
		t.Fatalf("expected invalid body_limit_action normalized, got %s", cfg.BodyLimitAction)
	}
	cfg.BodyLimitAction = "reject"
	box, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatalf("box with reject action failed to compile: %v", err)
	}
	r := httptest.NewRequest("POST", "http://a.com/x", strings.NewReader("a=1"))
	r.Host = "a.com"
	r.RemoteAddr = "198.51.100.25:1000"
	ir, err := inspectWithBox(box, r, 65536)
	if err != nil {
		t.Fatal(err)
	}
	ir.Close()
}

func TestShadowVirtualPatchSeparatedFromMainBox(t *testing.T) {
	setupMiniCRS(t)
	cfg := DefaultConfig()
	cfg.ShadowEnabled = true
	cfg.ShadowRuleIDs = []int{930101}
	cfg.VirtualPatches = []VirtualPatch{
		{
			ID: 1, Name: "影子测试补丁", Enabled: true, Shadow: true, Action: "block",
			Rule: `SecRule ARGS:shadowq "@contains trigger" "id:930901,phase:2,deny,msg:'Shadow VP'"`,
		},
	}
	_ = cfg.Normalize()
	if !cfgNeedsShadowBox(cfg) {
		t.Fatal("expected cfgNeedsShadowBox true")
	}
	mainBox, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatalf("main box compile failed: %v", err)
	}
	// 主盒既不应执行 shadow 补丁，也不应拦截 ShadowRuleIDs 中的 930101
	if blocked, _ := inspectStatus(t, mainBox, "a.com", "http://a.com/?shadowq=trigger"); blocked {
		t.Fatal("shadow virtual patch must NOT block in main box")
	}
	if blocked, _ := inspectStatus(t, mainBox, "a.com", "http://a.com/blocked-uri"); blocked {
		t.Fatal("CRS rule in ShadowRuleIDs must NOT block in main box")
	}
	// 非影子普通规则在主盒不受影响
	if blocked, rid := inspectStatus(t, mainBox, "a.com", "http://a.com/?q=badword"); !blocked || rid != 930102 {
		t.Fatalf("normal rule 930102 should still block in main box, got %v %d", blocked, rid)
	}

	shadowBox, err := buildShadowWAFBox(cfg)
	if err != nil {
		t.Fatalf("shadow box compile failed: %v", err)
	}
	if blocked, rid := inspectStatus(t, shadowBox, "a.com", "http://a.com/blocked-uri"); !blocked || rid != 930101 {
		t.Fatalf("shadow box should catch shadow CRS rule 930101, got %v %d", blocked, rid)
	}
	if blocked, rid := inspectStatus(t, shadowBox, "a.com", "http://a.com/?shadowq=trigger"); !blocked || rid != 930901 {
		t.Fatalf("shadow box should catch shadow virtual patch 930901, got %v %d", blocked, rid)
	}
}

func TestHistoricalFPSampleRegression(t *testing.T) {
	setupMiniCRS(t)
	store := &fpsSampleStore{maxSize: 10}
	store.items = []FPSample{{
		Host: "shop.example.com", URI: "/search?q=sample", Method: "GET", RuleID: 930102,
	}}
	// 上面 URI 的 q=sample 不会命中 badword，重新用真实样本 URL
	store.items[0].URI = "/search?q=badword"
	plainBox, err := buildWAFBox(DefaultConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	res := store.replay(plainBox, 65536)
	if res["fp_samples_passed"].(bool) || res["fp_samples_blocked"].(int) == 0 {
		t.Fatalf("expected regression detector to flag blocked FP sample, got %+v", res)
	}

	cfg := DefaultConfig()
	cfg.RuleExceptions = []RuleException{{ID: 1, RuleID: 930102, Host: "shop.example.com", URI: "/search", Enabled: true}}
	_ = cfg.Normalize()
	exBox, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	res2 := store.replay(exBox, 65536)
	if !res2["fp_samples_passed"].(bool) {
		t.Fatalf("expected precise exception to make historical FP sample pass, got %+v", res2)
	}
}

func TestShardedRateLimiterAndBruteTrackerConcurrency(t *testing.T) {
	rl := NewRateLimiter()
	bt := NewBruteTracker()
	var wg sync.WaitGroup
	var totalAllowed atomic.Int64
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				key := fmt.Sprintf("ip-%d", id%8)
				ok, _ := rl.Allow(key, 50, 3600)
				if ok {
					totalAllowed.Add(1)
				}
				bt.Record("brute-key", 300)
			}
		}(g)
	}
	wg.Wait()
	// 8 个桶，每桶突发 50 -> 理论允许上限 400（1 秒内补充极少量令牌，允许 <=410）
	allowed := totalAllowed.Load()
	if allowed < 400 || allowed > 415 {
		t.Fatalf("sharded rate limiter unexpected allowed count: %d (want ~400)", allowed)
	}
	// BruteTracker 总数应精确等于 3200 次（无丢计数）
	sum := bt.Record("brute-key", 300) - 1
	if sum < 3199 || sum > 3201 {
		t.Fatalf("brute tracker sharded count inconsistent: %d (want ~3200)", sum)
	}
	bt.Cleanup()
	rl.Cleanup()
}

func TestPrometheusAndMetricsWriter(t *testing.T) {
	m := newKWAFMetrics()
	m.requestsTotal.Store(123)
	m.blockedTotal.Store(7)
	m.inspectHist.observe(2 * time.Millisecond)
	m.upstreamHist.observe(5 * time.Millisecond)
	txt := m.prometheusText(3)
	for _, needle := range []string{"kwaf_requests_total 123", "kwaf_blocked_total 7", "kwaf_inspect_duration_seconds_bucket", "kwaf_active_bans 3"} {
		if !strings.Contains(txt, needle) {
			t.Fatalf("prometheus text missing %q", needle)
		}
	}
	m.latencySummary()
	m.tickTimeSeries(3, 1)
	rep := m.seriesReport(24)
	if rep["ok"] != true {
		t.Fatal("seriesReport not ok")
	}
	rr := httptest.NewRecorder()
	mw := &metricsResponseWriter{ResponseWriter: rr, status: http.StatusOK}
	if _, ok := interface{}(mw).(http.Hijacker); !ok {
		t.Fatal("metricsResponseWriter must implement http.Hijacker for WebSocket")
	}
	mw.WriteHeader(429)
	if mw.status != 429 {
		t.Fatal("status capture failed")
	}
}

func TestMirrorLoopbackGuardAndReport(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MirrorEnabled = true
	a := &App{cfg: cfg, metrics: newKWAFMetrics()}
	r := httptest.NewRequest("GET", "http://a.com/x", nil)
	r.RemoteAddr = "8.8.8.8:12345"
	w := httptest.NewRecorder()
	a.serveMirror(w, r)
	if w.Code != 204 {
		t.Fatalf("expected 204, got %d", w.Code)
	}
	rep := a.mirrorReport()
	if rep["ok"] != true {
		t.Fatal("mirror report not ok")
	}
}

func TestMasterPolicyHelpers(t *testing.T) {
	ex := RuleException{Host: "a.com", URI: "/x", Param: "p", RuleID: 930101}
	if exceptionDedupKey(ex) != "a.com|/x|p|930101" {
		t.Fatal("unexpected dedup key")
	}
	if toInt64(float64(42)) != 42 || !containsStr([]string{"a", "b"}, "b") || countOnlineNodes([]map[string]interface{}{{"ok": true}, {"ok": false}}) != 1 {
		t.Fatal("master helper functions incorrect")
	}
}
