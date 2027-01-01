package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

// newCripReportTestApp 构造隔离的上报器测试环境：临时 DataDir + 本地 httptest 服务端点，绝不触碰生产配置。
func newCripReportTestApp(t *testing.T, srvURL string) (*App, *CRIPCReporter) {
	t.Helper()
	a := newOpenPolicyTestApp(t)
	tmpData := t.TempDir()
	oldDataDir := DataDir
	DataDir = tmpData
	t.Cleanup(func() { DataDir = oldDataDir })

	cfg := a.getConfig()
	cfg.CRIPC.ReportURL = srvURL
	cfg.CRIPC.ReportEnabled = false
	cfg.CRIPC.ReportIntervalSec = 120
	a.cfg = cfg

	r := a.getCRIPCReporter()
	r.httpClient = &http.Client{Timeout: 5 * time.Second}
	return a, r
}

func TestCRIPCReportClassifyPrivacyWhitelist(t *testing.T) {
	app := &App{}
	cases := []struct {
		name string
		ev   SecurityEvent
		sig  string
		ok   bool
	}{
		{"crs strong", SecurityEvent{IP: "8.8.8.8", Category: "sqli", RuleID: 942100, Host: "secret.example.com", URI: "/union?password=1", UserAgent: "UA"}, "crs:942100", true},
		{"crs strong from RuleIDs", SecurityEvent{IP: "1.1.1.1", Category: "rce", RuleIDs: []int{932100, 910100}}, "crs:932100", true},
		{"honeypot", SecurityEvent{IP: "9.9.9.9", Category: "honeypot"}, "honeypot", true},
		{"honey_cred", SecurityEvent{IP: "208.67.222.222", Category: "honey_cred"}, "honeypot", true},
		{"scanner", SecurityEvent{IP: "149.112.112.112", Category: "scanner"}, "scanner", true},
		{"xss tier", SecurityEvent{IP: "8.8.4.4", Category: "xss", RuleID: 941100}, "xss", true},
		{"weak crs 920100 excluded", SecurityEvent{IP: "8.8.8.8", Category: "protocol", RuleID: 920100}, "", false},
		{"cc category not shared", SecurityEvent{IP: "8.8.8.8", Category: "cc"}, "", false},
		{"brute category not shared", SecurityEvent{IP: "8.8.8.8", Category: "brute"}, "", false},
		{"acl category not shared", SecurityEvent{IP: "8.8.8.8", Category: "acl"}, "", false},
		{"cripc self feedback blocked", SecurityEvent{IP: "8.8.8.8", Category: "cripc", RuleID: 977101}, "", false},
		{"977102 blocked", SecurityEvent{IP: "8.8.8.8", RuleID: 977102}, "", false},
		{"private ip", SecurityEvent{IP: "192.168.1.10", Category: "scanner"}, "", false},
		{"loopback", SecurityEvent{IP: "127.0.0.1", Category: "scanner"}, "", false},
		{"cgnat", SecurityEvent{IP: "100.64.1.2", Category: "scanner"}, "", false},
		{"doc net", SecurityEvent{IP: "203.0.113.9", Category: "scanner"}, "", false},
		{"cloudflare origin segment", SecurityEvent{IP: "173.245.48.1", Category: "scanner"}, "", false},
		{"invalid ip", SecurityEvent{IP: "not-an-ip", Category: "scanner"}, "", false},
	}
	for _, tc := range cases {
		ip, sig, ok := classifyCRIPCReportEvent(app, tc.ev)
		if ok != tc.ok || sig != tc.sig {
			t.Fatalf("%s: got ip=%q sig=%q ok=%v, want sig=%q ok=%v", tc.name, ip, sig, ok, tc.sig, tc.ok)
		}
		if ok && (strings.Contains(sig, "secret") || strings.Contains(ip, " ")) {
			t.Fatalf("privacy leak in output: ip=%q sig=%q", ip, sig)
		}
	}

	// 本地白名单豁免
	prefixes, err := compilePrefixes([]string{"8.8.8.8/32"})
	if err != nil {
		t.Fatal(err)
	}
	app.prefixes = prefixes
	if _, _, ok := classifyCRIPCReportEvent(app, SecurityEvent{IP: "8.8.8.8", Category: "scanner"}); ok {
		t.Fatal("whitelisted IP must not be reported")
	}
}

func TestCRIPCReporterStrictThreeFieldWirePayloadAndPersistence(t *testing.T) {
	var mu sync.Mutex
	var rawBodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		rawBodies = append(rawBodies, b)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		_, _ = w.Write([]byte(`{"ok":true,"accepted":3,"note":"queued"}`))
	}))
	defer srv.Close()

	a, r := newCripReportTestApp(t, srv.URL)
	fixedNow := time.Now().Unix()
	r.nowFn = func() int64 { return fixedNow }

	// 构造含敏感域名、URI 参数、Cookie、UA、正文摘要的事件，验证出站载荷严格只有 ip/sig/ts
	events := []SecurityEvent{
		{IP: "8.8.8.8", Category: "sqli", RuleID: 942100, Unix: fixedNow - 5, Host: "top-secret-shop.example.org", URI: "/login?user=admin&token=supersecretvalue", UserAgent: "SecretUA/9.9", Detail: "password=hunter2"},
		{IP: "1.1.1.1", Category: "honeypot", Unix: fixedNow - 4, Host: "top-secret-shop.example.org", URI: "/admin/honeypot?x=1"},
		{IP: "9.9.9.9", Category: "scanner", Unix: fixedNow - 3},
	}
	for _, ev := range events {
		r.observeEvent(ev)
	}
	r.drainInbox(a, 100)
	if got := r.Status(a, false)["pending_count"]; got != 3 {
		t.Fatalf("pending_count=%v, want 3", got)
	}
	// 同 IP 24h 冷却去重
	r.observeEvent(SecurityEvent{IP: "8.8.8.8", Category: "scanner", Unix: fixedNow - 1})
	r.drainInbox(a, 100)
	if got := r.Status(a, false)["pending_count"]; got != 3 {
		t.Fatalf("cooldown failed, pending_count=%v", got)
	}

	a.cfg.CRIPC.ReportEnabled = true
	a.cfg.CRIPC.ReportURL = srv.URL
	var last time.Time
	r.flushTickOnce(a, &last, true)

	mu.Lock()
	if len(rawBodies) != 1 {
		t.Fatalf("expected 1 HTTP report request, got %d", len(rawBodies))
	}
	raw := string(rawBodies[0])
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(rawBodies[0], &outer); err != nil {
		t.Fatal(err)
	}
	var items []map[string]interface{}
	if err := json.Unmarshal(outer["reports"], &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("got %d report items, want 3", len(items))
	}
	for i, it := range items {
		if len(it) != 3 {
			t.Fatalf("item %d has %d keys, want strictly 3: %v", i, len(it), it)
		}
		for _, k := range []string{"ip", "sig", "ts"} {
			if _, ok := it[k]; !ok {
				t.Fatalf("item %d missing key %s", i, k)
			}
		}
	}
	mu.Unlock()

	for _, forbidden := range []string{"top-secret-shop", "supersecretvalue", "hunter2", "SecretUA", "uri", "host", "cookie", "user_agent", "body", "detail"} {
		if strings.Contains(strings.ToLower(raw), strings.ToLower(forbidden)) {
			t.Fatalf("outbound payload leaked forbidden field/value %q: %s", forbidden, raw)
		}
	}

	// 落盘权限与重启恢复
	fi, err := os.Stat(cripReportPath())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("cripReportPath perm=%o, want 600", fi.Mode().Perm())
	}
	r2 := &CRIPCReporter{
		pendingIPs: map[string]struct{}{}, cooldown: map[string]int64{},
		inbox: make(chan SecurityEvent, 16), trigger: make(chan struct{}, 1),
		httpClient: &http.Client{Timeout: time.Second}, nowFn: r.nowFn,
	}
	r2.loadDisk(cripReportPath())
	if r2.nodeID != r.nodeID || r2.nodeSecret != r.nodeSecret {
		t.Fatal("identity not persisted across reload")
	}
	if len(r2.history) != 3 || len(r2.pending) != 0 {
		t.Fatalf("unexpected persisted history=%d pending=%d", len(r2.history), len(r2.pending))
	}

	// Status 输出绝不包含 node_secret
	stBytes, _ := json.Marshal(r.Status(a, true))
	if bytes.Contains(stBytes, []byte(r.nodeSecret)) || bytes.Contains(stBytes, []byte(`"node_secret"`)) {
		t.Fatal("Status JSON leaked node_secret")
	}
}

func TestCRIPCReporterBackoff429ThrottleAndRevoke(t *testing.T) {
	var calls atomic.Int32
	var revokeCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/report":
			n := calls.Add(1)
			if n == 1 {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"ok":false,"error":"node_circuit_open","retry_after":600}`))
				return
			}
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"ok":true,"accepted":1}`))
		case "/api/report/revoke":
			revokeCalls.Add(1)
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true,"revoked":1,"msg":"已撤销本节点未过期的全部上报贡献"}`))
		case "/api/report/status":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true,"registered":true,"items_24h":1,"promoted_ips":0}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	a, r := newCripReportTestApp(t, srv.URL)
	nowVal := time.Now().Unix()
	r.nowFn = func() int64 { return nowVal }
	a.cfg.CRIPC.ReportEnabled = true

	r.observeEvent(SecurityEvent{IP: "8.8.8.8", Category: "scanner", Unix: nowVal})
	r.drainInbox(a, 10)
	var last time.Time
	r.flushTickOnce(a, &last, true) // 第一次 429
	if calls.Load() != 1 {
		t.Fatalf("calls=%d want 1", calls.Load())
	}
	st := r.Status(a, false)
	if st["backoff_remaining"].(int64) != 600 {
		t.Fatalf("backoff_remaining=%v, want 600 (from retry_after)", st["backoff_remaining"])
	}
	if st["pending_count"].(int) != 1 {
		t.Fatal("429 must keep item in pending queue for retry")
	}
	// 退避期内即使 force 也不重发
	r.flushTickOnce(a, &last, true)
	if calls.Load() != 1 {
		t.Fatal("request sent during backoff window")
	}
	// 退避结束后重试成功
	nowVal += 601
	r.flushTickOnce(a, &last, true)
	if calls.Load() != 2 || r.Status(a, false)["pending_count"].(int) != 0 {
		t.Fatalf("retry after backoff failed: calls=%d status=%v", calls.Load(), r.Status(a, false))
	}

	// 10 分钟滑动窗口本地节流：已有 190 条发送记录时，30 条待发最多只发 10 条
	nowVal = time.Now().Unix() + 1000
	r.mu.Lock()
	r.sendTimes = nil
	for i := 0; i < 190; i++ {
		r.sendTimes = append(r.sendTimes, nowVal-30)
	}
	for i := 0; i < 30; i++ {
		ip := fmt.Sprintf("8.8.%d.%d", (i/250)+1, (i%250)+1)
		r.pending = append(r.pending, cripReportItem{IP: ip, Sig: "scanner", TS: nowVal})
	}
	r.mu.Unlock()
	r.flushTickOnce(a, &last, true)
	if got := r.Status(a, false)["pending_count"].(int); got != 20 {
		t.Fatalf("10m throttle should send 10 of 30 items, pending=%d want 20", got)
	}

	// Revoke 撤销：远端调用 + 清空本地队列/历史/冷却
	r.Revoke(a)
	if revokeCalls.Load() != 1 {
		t.Fatalf("remote revoke calls=%d want 1", revokeCalls.Load())
	}
	st = r.Status(a, false)
	if st["pending_count"].(int) != 0 {
		t.Fatal("Revoke did not clear local pending queue")
	}
	for _, h := range r.history {
		if !h.Revoked {
			t.Fatal("Revoke did not mark local history as revoked")
		}
	}
	// 撤销后冷却清空，同一 IP 可重新入队
	r.observeEvent(SecurityEvent{IP: "8.8.8.8", Category: "scanner", Unix: r.nowFn()})
	r.drainInbox(a, 10)
	if r.Status(a, false)["pending_count"].(int) != 1 {
		t.Fatal("cooldown was not cleared after Revoke")
	}
}

func TestCRIPCEventLogHookNonBlockingWhenInboxFull(t *testing.T) {
	r := &CRIPCReporter{
		pendingIPs: map[string]struct{}{}, cooldown: map[string]int64{},
		inbox: make(chan SecurityEvent, 4096), trigger: make(chan struct{}, 1),
		nowFn: func() int64 { return time.Now().Unix() },
	}
	for i := 0; i < 4096; i++ {
		r.observeEvent(SecurityEvent{IP: "8.8.8.8"})
	}
	tmp := t.TempDir()
	el := NewEventLog(filepath.Join(tmp, "logs"), filepath.Join(tmp, "data"))
	defer el.Close()
	el.SetReportHook(r.observeEvent)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			el.Add(SecurityEvent{IP: "8.8.8.8", Category: "scanner", Action: "403", URI: "/a"})
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("EventLog.Add blocked on full reporter inbox — hot path must never block")
	}
	if r.statDropped.Load() == 0 {
		t.Fatal("expected dropped counter to increase when inbox full")
	}
	// 释放容量后新事件可进入
	<-r.inbox
	el.Add(SecurityEvent{IP: "1.1.1.1", Category: "scanner", Action: "403", URI: "/b"})
}

func TestCRIPCReporterDefaultOptInAndUDSRoutes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/report":
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/report/revoke":
			_, _ = w.Write([]byte(`{"ok":true,"revoked":0}`))
		case "/api/report/status":
			_, _ = w.Write([]byte(`{"ok":true,"registered":true,"items_24h":0}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	a, r := newCripReportTestApp(t, srv.URL)
	_ = r
	// 默认配置必须是 Opt-in 关闭
	def := DefaultCRIPCConfig()
	if def.ReportEnabled {
		t.Fatal("DefaultCRIPCConfig ReportEnabled must be false (Opt-in)")
	}

	// 1. 状态查询（默认关闭）
	req := httptest.NewRequest("GET", "/api/cripc/report/status", nil)
	rec := httptest.NewRecorder()
	a.handleAdmin(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status route code=%d body=%s", rec.Code, rec.Body.String())
	}
	var stResp map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &stResp)
	if stResp["enabled"] != false {
		t.Fatalf("fresh reporter must be disabled by default, got %v", stResp["enabled"])
	}

	// 2. 非法 URL 拒绝
	badBody := strings.NewReader(`{"report_url":"ftp://bad.example"}`)
	rec = httptest.NewRecorder()
	a.handleAdmin(rec, httptest.NewRequest("POST", "/api/cripc/report/config", badBody))
	if rec.Code != 400 {
		t.Fatalf("invalid report_url must return 400, got %d", rec.Code)
	}

	// 3. 开启 -> 再退出并撤销关闭
	okBody := fmt.Sprintf(`{"report_enabled":true,"report_url":%q,"report_interval_sec":120}`, srv.URL)
	rec = httptest.NewRecorder()
	a.handleAdmin(rec, httptest.NewRequest("POST", "/api/cripc/report/config", strings.NewReader(okBody)))
	if rec.Code != 200 {
		t.Fatalf("enable route failed code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !a.getConfig().CRIPC.ReportEnabled {
		t.Fatal("ReportEnabled not applied to config")
	}

	// remote=1 查询远端节点状态合并返回
	rec = httptest.NewRecorder()
	a.handleAdmin(rec, httptest.NewRequest("GET", "/api/cripc/report/status?remote=1", nil))
	if !strings.Contains(rec.Body.String(), `"server"`) || strings.Contains(rec.Body.String(), `"node_secret"`) {
		t.Fatalf("remote status bad body: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	a.handleAdmin(rec, httptest.NewRequest("POST", "/api/cripc/report/revoke", strings.NewReader(`{"disable":true}`)))
	if rec.Code != 200 {
		t.Fatalf("revoke route code=%d body=%s", rec.Code, rec.Body.String())
	}
	if a.getConfig().CRIPC.ReportEnabled {
		t.Fatal("revoke disable=true must turn off ReportEnabled")
	}
}
