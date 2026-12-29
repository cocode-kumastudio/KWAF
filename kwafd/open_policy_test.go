package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// newOpenPolicyTestApp 构造完全隔离的测试实例：不监听公网端口、不改 Nginx、不写真实 /www/server/kwaf 配置。
func newOpenPolicyTestApp(t *testing.T) *App {
	t.Helper()
	setupTempAdvEnv(t)
	tmp := t.TempDir()

	oldCfgPath := DefaultConfigPath
	DefaultConfigPath = filepath.Join(tmp, "config.json")
	oldCustom := CustomRulesDir
	CustomRulesDir = filepath.Join(tmp, "custom_rules")
	os.MkdirAll(CustomRulesDir, 0700)
	t.Cleanup(func() {
		DefaultConfigPath = oldCfgPath
		CustomRulesDir = oldCustom
		packPatchStore.Store([]VirtualPatch(nil))
	})
	packPatchStore.Store([]VirtualPatch(nil))

	cfg := DefaultConfig()
	cfg.ProxyEnabled = false
	cfg.NginxManaged = false
	cfg.Sites = nil
	cfg.AutoBanEnabled = false
	cfg.Advanced.RolloutDisabled = true
	cfg.Advanced.UpdatePrecheckMaxFP = 2
	cfg.Normalize()

	a := &App{
		cfg:     cfg,
		engine:  NewEngineManager(),
		bans:    NewBanManager(filepath.Join(tmp, "bans.json")),
		nginx:   NewNginxManager(),
		events:  NewEventLog(filepath.Join(tmp, "logs"), filepath.Join(tmp, "data")),
		abTrack: NewBruteTracker(),
	}
	a.proxy = NewProxyManager(a)
	if err := a.engine.Apply(cfg); err != nil {
		t.Fatalf("initial engine compile failed (需本机存在 CRS 目录 /www/server/kwaf/crs): %v", err)
	}
	return a
}

func addAllowedURIs(a *App, uris []string) {
	for i, u := range uris {
		req := httptest.NewRequest("GET", u, nil)
		req.Host = "shop.example.com"
		ip := "203.0.113.10"
		if i%2 == 1 {
			ip = "203.0.113.11"
		}
		a.getAdv().ring.AddAllowed(req, ip, false)
	}
}

func TestNormalTrafficReplayPrecheckAndSkipOnce(t *testing.T) {
	a := newOpenPolicyTestApp(t)

	// 1. 样本不足 20 条时跳过预检并放行
	addAllowedURIs(a, []string{"/docs/a", "/docs/b", "/news/1"})
	smallPatch := []VirtualPatch{{
		ID: 9001, Name: "block docs", Enabled: true, Action: "block", Severity: "high",
		Rule: `SecRule REQUEST_URI "@contains /docs/" "id:9600101,phase:1,deny,status:403,msg:'precheck test block'"`,
	}}
	rep := a.runRulesReplayPrecheck(smallPatch, true)
	if passed, _ := rep["passed"].(bool); !passed {
		t.Fatalf("small sample precheck should pass (skipped): %#v", rep)
	}
	if skipped, _ := rep["skipped"].(bool); !skipped {
		t.Fatalf("small sample precheck should be marked skipped: %#v", rep)
	}

	// 2. 30 条正常业务流量全被候选规则误拦（100% > 2%）→ 拒绝切换
	uris := make([]string, 0, 30)
	for i := 0; i < 30; i++ {
		if i%2 == 0 {
			uris = append(uris, "/docs/page")
		} else {
			uris = append(uris, "/api/v1/items")
		}
	}
	addAllowedURIs(a, uris)
	// 确认所选正常样本本身不被线上基线 CRS 拦截
	baseReq := httptest.NewRequest("GET", "/docs/page", nil)
	baseReq.Host = "shop.example.com"
	if bres, err := a.engine.InspectRequest(baseReq, 1048576); err == nil {
		blocked := bres.interrupted != nil
		bres.Close()
		if blocked {
			t.Fatal("baseline sample unexpectedly blocked by CRS; adjust sample URI")
		}
	}

	next := cloneConfig(a.getConfig())
	next.VirtualPatches = smallPatch
	if _, err := a.applyNewConfigPrecheck(next, "test reject", false); err == nil || !strings.Contains(err.Error(), "回放预检未通过") {
		t.Fatalf("expected precheck rejection error, got %v", err)
	}
	if len(a.getConfig().VirtualPatches) != 0 {
		t.Fatal("rejected config must not be applied to live config")
	}
	last := a.getLastPrecheck()
	if passed, _ := last["passed"].(bool); passed {
		t.Fatalf("last precheck report should record failure: %#v", last)
	}

	// 编译失败的规则直接返回 compile_ok=false，不影响线上
	badRep := a.runRulesReplayPrecheck([]VirtualPatch{{
		ID: 9002, Enabled: true, Action: "block",
		Rule: `SecRule REQUEST_URI "@nonexistent_operator_xyz 1" "id:9600199,phase:1,deny"`,
	}}, true)
	if ok, _ := badRep["compile_ok"].(bool); ok {
		t.Fatalf("invalid SecLang must fail compilation: %#v", badRep)
	}

	// 3. force=true 一次性跳过预检，且不将 skip_precheck_once 持久化落盘
	nextForce := cloneConfig(a.getConfig())
	nextForce.VirtualPatches = smallPatch
	if _, err := a.applyNewConfigPrecheck(nextForce, "test force apply", true); err != nil {
		t.Fatalf("force apply should succeed: %v", err)
	}
	if a.getConfig().SkipPrecheckOnce {
		t.Fatal("in-memory SkipPrecheckOnce must be cleared after apply")
	}
	saved, err := loadConfig(DefaultConfigPath)
	if err != nil {
		t.Fatalf("saved config reload failed: %v", err)
	}
	if saved.SkipPrecheckOnce || len(saved.VirtualPatches) != 1 {
		t.Fatalf("persisted config mismatch: skip=%v patches=%d", saved.SkipPrecheckOnce, len(saved.VirtualPatches))
	}
}

func TestManualBypassPersistedAndStatus(t *testing.T) {
	a := newOpenPolicyTestApp(t)
	next := cloneConfig(a.getConfig())
	next.ProxyEnabled = false
	next.NginxManaged = false
	next.ManualBypass = true
	if _, err := a.applyNewConfig(next); err != nil {
		t.Fatalf("apply manual bypass config failed: %v", err)
	}
	st := getBypassStatus(a)
	if st["manual_bypass"] != true || st["proxy_enabled"] != false {
		t.Fatalf("getBypassStatus mismatch: %#v", st)
	}
	saved, err := loadConfig(DefaultConfigPath)
	if err != nil || !saved.ManualBypass {
		t.Fatalf("manual_bypass not persisted: err=%v", err)
	}
	// 写 watchlog 并验证 tailTextFile 尾部截取
	for i := 0; i < 20; i++ {
		a.writeWatchdogLog(strings.Repeat("x", 3))
	}
	if lines := tailTextFile(dataFilePath("watchdog.log"), 5); len(lines) != 5 {
		t.Fatalf("tailTextFile expected 5 lines, got %d", len(lines))
	}
}

func TestSearchSpiderReverseForwardDNSAndModuleBypass(t *testing.T) {
	oldLookupAddr := spiderLookupAddr
	oldLookupIP := spiderLookupIP
	t.Cleanup(func() { spiderLookupAddr = oldLookupAddr; spiderLookupIP = oldLookupIP })

	dnsCalls := 0
	spiderLookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		dnsCalls++
		switch ip {
		case "203.0.113.20":
			return []string{"crawl-203-0-113-20.googlebot.com."}, nil
		case "203.0.113.21":
			return []string{"fake-ptr.evil-example.com."}, nil
		case "203.0.113.22":
			return []string{"crawl.baidu.com."}, nil // 百度 UA 才是匹配后缀；下面用 Googlebot UA 测跨族拒绝
		case "203.0.113.23":
			return []string{"unverified-forward.googlebot.com."}, nil
		default:
			return nil, context.DeadlineExceeded
		}
	}
	spiderLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		switch strings.ToLower(strings.TrimSuffix(host, ".")) {
		case "crawl-203-0-113-20.googlebot.com":
			return []net.IP{net.ParseIP("203.0.113.20")}, nil
		case "crawl.baidu.com":
			return []net.IP{net.ParseIP("203.0.113.99")}, nil // 正反向不一致
		case "unverified-forward.googlebot.com":
			return []net.IP{net.ParseIP("198.51.100.7")}, nil
		}
		return nil, context.DeadlineExceeded
	}

	a := &App{
		cfg:    DefaultConfig(),
		bans:   NewBanManager(filepath.Join(t.TempDir(), "bans.json")),
		events: NewEventLog(t.TempDir(), t.TempDir()),
	}
	a.cfg.Advanced.HoneypotEnabled = true
	a.cfg.Advanced.HoneypotTarpit = false
	a.cfg.Advanced.HoneypotBanSec = 60
	a.cfg.Advanced.BotGuardEnabled = true
	a.cfg.Advanced.BotGuardMode = "challenge"
	a.cfg.Advanced.BotGuardDifficulty = 1
	a.cfg.Advanced.RolloutCanaryPercent = 100

	// 普通访客 UA 不触发任何 DNS 查询
	if ok, _ := a.shouldBypassSpiderProtection("203.0.113.20", "Mozilla/5.0 Chrome/130.0"); ok || dnsCalls != 0 {
		t.Fatalf("non-spider UA must skip DNS lookup: ok=%v dnsCalls=%d", ok, dnsCalls)
	}

	// 真实 Googlebot：PTR 后缀正确 + 正向解析一致 → 双向核验通过
	baiduStyleGoogleIP := "203.0.113.20"
	ok, ptr := a.shouldBypassSpiderProtection(baiduStyleGoogleIP, "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	if !ok || ptr != "crawl-203-0-113-20.googlebot.com" {
		t.Fatalf("legit Googlebot should verify: ok=%v ptr=%s", ok, ptr)
	}
	// 同一缓存 IP 换用 Baiduspider UA（族不一致）不能复用 Google 的缓存结论
	if ok2, _ := a.isVerifiedSearchSpider(baiduStyleGoogleIP, "Baiduspider"); ok2 {
		t.Fatal("cached positive result must not cross-verify a different spider family UA")
	}

	// 伪造 PTR（非官方后缀）
	if ok, _ := a.shouldBypassSpiderProtection("203.0.113.21", "Googlebot"); ok {
		t.Fatal("fake PTR domain must be rejected")
	}
	// 跨蜘蛛族后缀（Baidu UA 匹配非百度后缀 crawl.baidu.com? 此处 crawl.baidu.com 本身属于百度后缀但正反向不一致）
	if ok, _ := a.shouldBypassSpiderProtection("203.0.113.22", "Baiduspider"); ok {
		t.Fatal("mismatched forward A record must be rejected")
	}
	// PTR 后缀合法但正向解析指向其他 IP
	if ok, _ := a.shouldBypassSpiderProtection("203.0.113.23", "Googlebot"); ok {
		t.Fatal("forward A mismatch must be rejected")
	}

	// PoW 反爬联动：真蜘蛛跳过挑战，伪造 UA 被下发挑战
	uaGoogle := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	reqReal := httptest.NewRequest("GET", "/article/1", nil)
	reqReal.Header.Set("Accept", "text/html")
	recReal := httptest.NewRecorder()
	if handled := a.handleBotGuard(recReal, reqReal, baiduStyleGoogleIP, uaGoogle); handled {
		t.Fatal("verified search spider must bypass PoW challenge")
	}

	reqFake := httptest.NewRequest("GET", "/article/1", nil)
	reqFake.Header.Set("Accept", "text/html")
	recFake := httptest.NewRecorder()
	if handled := a.handleBotGuard(recFake, reqFake, "203.0.113.21", uaGoogle); !handled {
		t.Fatal("spoofed Googlebot UA must receive PoW challenge")
	}

	// 蜜饵联动：真蜘蛛踩蜜饵链接不拦截不封禁；伪造 UA 踩蜜饵链接被拦截
	hpPath := a.makeHoneypotLink()
	hpReal := httptest.NewRequest("GET", hpPath, nil)
	hpReal.Header.Set("User-Agent", uaGoogle)
	if handled := a.handleHoneypotRequest(httptest.NewRecorder(), hpReal, baiduStyleGoogleIP); handled {
		t.Fatal("verified spider must skip honeypot ban")
	}
	hpFake := httptest.NewRequest("GET", hpPath, nil)
	hpFake.Header.Set("User-Agent", uaGoogle)
	if handled := a.handleHoneypotRequest(httptest.NewRecorder(), hpFake, "203.0.113.21"); !handled {
		t.Fatal("spoofed spider UA should still be caught by honeypot")
	}

	// 关闭蜘蛛白名单开关后，已验证蜘蛛也不再豁免 PoW
	a.cfg.Advanced.SpiderWhitelistDisabled = true
	a.getAdv().spiders.clear()
	recOff := httptest.NewRecorder()
	if handled := a.handleBotGuard(recOff, httptest.NewRequest("GET", "/article/1", nil), baiduStyleGoogleIP, uaGoogle); !handled {
		t.Fatal("when spider whitelist disabled, verified spider should be challenged again")
	}
}

func TestCommunityCMSRulesCompileAndMatch(t *testing.T) {
	rulePath, err := filepath.Abs(filepath.Join("..", "plugin", "kwaf", "rules", "community", "KWAF-CN-CMS.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rulePath); err != nil {
		t.Fatalf("community rule file not found: %v", err)
	}
	directives := "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess Off\nSecAuditEngine Off\nSecDataDir /tmp/\nSecRequestBodyLimit 1048576\nInclude " + strconvQuote(rulePath) + "\n"
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("community rules failed to compile under Coraza: %v", err)
	}
	box := &wafBox{waf: waf}

	check := func(method, uri, ct, body string) (bool, []int) {
		t.Helper()
		req := httptest.NewRequest(method, uri, bytes.NewBufferString(body))
		req.Host = "cms.example.com"
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		res, err := inspectWithBox(box, req, 1048576)
		if err != nil {
			t.Fatalf("inspect failed for %s: %v", uri, err)
		}
		defer res.Close()
		ids := []int{}
		for _, m := range res.matches {
			ids = append(ids, m.RuleID)
		}
		return res.interrupted != nil, ids
	}

	positive := []struct {
		id   int
		m, u string
		ct   string
		b    string
	}{
		{1910001, "GET", "/index.php?s=index/think%5Capp/invokefunction&function=call_user_func_array&vars[0]=system", "", ""},
		{1910002, "GET", "/index.php?s=index&_method=__construct&filter[]=system&method=get", "", ""},
		{1910003, "GET", "/index.php?s=think%5Crequest/input&filter=system", "", ""},
		{1910004, "GET", "/index.php?s=think%5Ctemplate%5Cdriver%5Cfile/write&content=hello", "", ""},
		{1910005, "GET", "/index.php?GLOBALS[cfg]=1", "", ""},
		{1910006, "POST", "/xmlrpc.php", "text/xml", `<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params></params></methodCall>`},
		{1910007, "GET", "/wp-config.php.bak", "", ""},
		{1910008, "POST", "/plus/plupload.php", "application/x-www-form-urlencoded", "filename=shell.php&name=shell.php"},
		{1910009, "GET", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "", ""},
		{1910010, "GET", "/backup/db_backup202612.sql.gz", "", ""},
	}
	for _, tc := range positive {
		blocked, ids := check(tc.m, tc.u, tc.ct, tc.b)
		found := false
		for _, id := range ids {
			if id == tc.id {
				found = true
			}
		}
		if !blocked || !found {
			t.Errorf("expected rule %d to block %s %s (blocked=%v matchedIDs=%v)", tc.id, tc.m, tc.u, blocked, ids)
		}
	}

	negative := []struct{ m, u, ct, b string }{
		{"GET", "/index.php?s=/index/article/detail&id=5", "", ""},                                             // ThinkPHP 正常路由
		{"GET", "/index.php?function=systematic", "", ""},                                                      // 普通参数值包含 system 前缀
		{"GET", "/index.php?filter%5B0%5D=htmlspecialchars", "", ""},                                           // 正常 filter 函数
		{"GET", "/index.php?globals_count=2", "", ""},                                                          // 普通参数名 globals_count
		{"POST", "/xmlrpc.php", "text/xml", `<methodCall><methodName>pingback.ping</methodName></methodCall>`}, // 正常 pingback
		{"GET", "/xmlrpc.php", "", ""},
		{"POST", "/plus/plupload.php", "application/x-www-form-urlencoded", "filename=photo.jpg"}, // 正常图片上传
		{"GET", "/search?q=phpunit+usage", "", ""},                                                // 搜索关键词不误伤
		{"GET", "/wp-config.php", "", ""},                                                         // 正常路径（由其他规则或服务器权限控制）
	}
	for _, tc := range negative {
		if blocked, ids := check(tc.m, tc.u, tc.ct, tc.b); blocked {
			t.Errorf("community rule false positive on normal request %s %s (matched=%v)", tc.m, tc.u, ids)
		}
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestJSONPackImportAndBypassAdminAPI(t *testing.T) {
	a := newOpenPolicyTestApp(t)

	// 导入明文 JSON 规则数组 → 进入 VirtualPatches 可逐条编辑
	rulesJSON := `[{"id":9527101,"name":"公开JSON规则","action":"block","severity":"high","enabled":true,"rule":"SecRule REQUEST_URI \"@contains kwaf_json_import_test\" \"id:9527101,phase:1,deny,status:403\""}]`
	b64 := base64Std(rulesJSON)
	body, _ := json.Marshal(map[string]interface{}{"filename": "community.json", "data_base64": b64})
	req := httptest.NewRequest("POST", "/api/packs/import", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	a.handleLicensePackAdmin(rec, req)
	var res map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("JSON rule import failed: %s", rec.Body.String())
	}
	if len(a.getConfig().VirtualPatches) != 1 {
		t.Fatalf("expected 1 VirtualPatch after JSON import, got %d", len(a.getConfig().VirtualPatches))
	}

	// 状态接口返回纯签名模式
	stReq := httptest.NewRequest("GET", "/api/license/status", nil)
	stRec := httptest.NewRecorder()
	a.handleLicensePackAdmin(stRec, stReq)
	_ = stRec

	// 回放预检 HTTP 接口：不改动线上引擎
	precheckBody := `{"virtual_patches":[{"id":9527199,"name":"never","enabled":true,"action":"block","rule":"SecRule REQUEST_URI \"@contains never_match_zz\" \"id:9527199,phase:1,deny\""}]}`
	prRec := httptest.NewRecorder()
	a.handleAdmin(prRec, httptest.NewRequest("POST", "/api/rules/precheck", strings.NewReader(precheckBody)))
	var prRes map[string]interface{}
	_ = json.Unmarshal(prRec.Body.Bytes(), &prRes)
	if passed, _ := prRes["passed"].(bool); !passed {
		t.Fatalf("harmless precheck candidate should pass: %s", prRec.Body.String())
	}

	// 蜘蛛核验接口：非法 IP 返回 ok:false
	spRec := httptest.NewRecorder()
	a.handleAdmin(spRec, httptest.NewRequest("GET", "/api/spider/verify?ip=not-an-ip", nil))
	var spRes map[string]interface{}
	_ = json.Unmarshal(spRec.Body.Bytes(), &spRes)
	if ok, _ := spRes["ok"].(bool); ok {
		t.Fatalf("invalid IP must return ok=false: %s", spRec.Body.String())
	}

	// 看门狗/直连状态接口
	bpRec := httptest.NewRecorder()
	a.handleAdmin(bpRec, httptest.NewRequest("GET", "/api/protection/bypass", nil))
	var bpRes map[string]interface{}
	_ = json.Unmarshal(bpRec.Body.Bytes(), &bpRes)
	if ok, _ := bpRes["ok"].(bool); !ok {
		t.Fatalf("GET /api/protection/bypass failed: %s", bpRec.Body.String())
	}

}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
