package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupTempAdvEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	advDataDirOverride = dir
	advRolloutDirOverride = filepath.Join(dir, "rollout")
	t.Cleanup(func() {
		advDataDirOverride = ""
		advRolloutDirOverride = ""
	})
	return dir
}

// ---------- 1. TLS ClientHello 解析与 JA3/JA4 ----------

func buildSyntheticClientHello(t *testing.T, withGREASE bool) []byte {
	t.Helper()
	// 构造扩展体
	ext := func(id uint16, body []byte) []byte {
		b := []byte{byte(id >> 8), byte(id), byte(len(body) >> 8), byte(len(body))}
		return append(b, body...)
	}
	// SNI
	sni := "example.com"
	sniEntry := []byte{0, byte(len(sni) + 3), 0, byte(len(sni))}
	sniEntry = append(sniEntry, []byte(sni)...)
	sniList := append([]byte{byte(len(sniEntry) >> 8), byte(len(sniEntry))}, sniEntry...)

	exts := []byte{}
	if withGREASE {
		exts = append(exts, ext(0x0a0a, nil)...)
	}
	exts = append(exts, ext(0, sniList)...)
	exts = append(exts, ext(10, []byte{0, 4, 0x00, 0x1d, 0x00, 0x17})...) // x25519, secp256r1
	exts = append(exts, ext(11, []byte{1, 0})...)
	exts = append(exts, ext(13, []byte{0, 4, 0x04, 0x03, 0x08, 0x04})...)
	exts = append(exts, ext(16, []byte{0, 3, 2, 'h', '2'})...)         // h2
	exts = append(exts, ext(43, []byte{4, 0x03, 0x04, 0x03, 0x03})...) // TLS1.3, TLS1.2

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy version 771
	rnd := make([]byte, 32)
	body.Write(rnd)
	body.WriteByte(0)                                                             // session id len 0
	ciphers := []byte{0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2b, 0xc0, 0x2c} // GREASE + 4 real
	if !withGREASE {
		ciphers = ciphers[2:]
	}
	binary.Write(&body, binary.BigEndian, uint16(len(ciphers)))
	body.Write(ciphers)
	body.Write([]byte{1, 0}) // compression methods: null
	binary.Write(&body, binary.BigEndian, uint16(len(exts)))
	body.Write(exts)

	hs := new(bytes.Buffer)
	hs.WriteByte(1) // ClientHello
	hs.Write([]byte{byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())})
	hs.Write(body.Bytes())

	rec := new(bytes.Buffer)
	rec.Write([]byte{22, 0x03, 0x01}) // handshake record
	binary.Write(rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestClientHelloJA3JA4Parsing(t *testing.T) {
	rec := buildSyntheticClientHello(t, true)
	p, ok := parseClientHelloPayload(rec[5:])
	if !ok {
		t.Fatal("parseClientHelloPayload failed")
	}
	ja3, ja4, _, hasGREASE, cc, ec, mv := computeJA3JA4(p)
	if !hasGREASE || cc != 4 || mv != 0x0304 {
		t.Fatalf("unexpected GREASE/cipher count/version: grease=%v cc=%d mv=%x", hasGREASE, cc, mv)
	}
	if !strings.Contains(ja4, "_") || !strings.HasPrefix(ja4, "t13d") {
		t.Fatalf("unexpected JA4: %s", ja4)
	}
	if strings.Contains(ja3, "2570") {
		t.Fatalf("JA3 should filter GREASE: %s", ja3)
	}
	t.Logf("JA3=%s JA4=%s ec=%d", ja3, ja4, ec)

	// 无 GREASE 且非浏览器 UA 检查
	rec2 := buildSyntheticClientHello(t, false)
	p2, ok2 := parseClientHelloPayload(rec2[5:])
	if !ok2 {
		t.Fatal("parse2 failed")
	}
	_, _, _, hg2, _, _, _ := computeJA3JA4(p2)
	if hg2 {
		t.Fatal("expected HasGREASE=false")
	}
	fp := &clientTLSFP{HasGREASE: false, CipherCount: 4}
	if suspiciousBrowserTLS("Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36", fp) == "" {
		t.Fatal("expected suspicious TLS/UA mismatch")
	}
	if suspiciousBrowserTLS("curl/8.0", fp) != "" {
		t.Fatal("curl UA should not trigger browser GREASE heuristic")
	}
}

// ---------- 2. PoW 与 Cookie ----------

func TestPoWNonceAndCookie(t *testing.T) {
	setupTempAdvEnv(t)
	el := NewEventLog(t.TempDir(), t.TempDir())
	defer el.Close()
	a := &App{cfg: DefaultConfig(), events: el}
	ip := "203.0.113.5"
	nonce := makePOWNonce(a, ip, 4)
	diff, ok := verifyPOWNonce(a, nonce, ip)
	if !ok || diff != 4 {
		t.Fatalf("verifyPOWNonce failed: diff=%d ok=%v", diff, ok)
	}
	if _, ok := verifyPOWNonce(a, nonce, "203.0.113.99"); ok {
		t.Fatal("nonce should be bound to IP")
	}
	// 找到一个满足 4 个 0 的解并走 HTTP 校验流程（临时将难度降为 2 加速）
	nonce2 := makePOWNonce(a, ip, 2)
	ans := -1
	for c := 0; c < 20000; c++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", nonce2, c)))
		if hexPrefixZero(hex.EncodeToString(h[:]), 2) {
			ans = c
			break
		}
	}
	if ans < 0 {
		t.Fatal("no solution found")
	}
	cfg := a.getConfig()
	cfg.Advanced.BotGuardEnabled = true
	cfg.Advanced.BotGuardMode = "challenge"
	cfg.Advanced.BotGuardDifficulty = 2
	req := httptest.NewRequest("GET", "/__kwaf_pow_verify?nonce="+nonce2+"&ans="+fmt.Sprint(ans), nil)
	rec := httptest.NewRecorder()
	a.handleBotGuard(rec, req, ip, "Mozilla/5.0")
	if rec.Code != 200 {
		t.Fatalf("pow verify returned %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	var passVal string
	for _, c := range cookies {
		if c.Name == "__kwaf_pw" {
			passVal = c.Value
		}
	}
	if !validBotCookie(a, passVal, ip) {
		t.Fatal("issued bot pass cookie should be valid")
	}

	// 下发挑战页：验证挑战 HTML 内嵌求解器与 nonce
	req2 := httptest.NewRequest("GET", "http://example.com/", nil)
	req2.Header.Set("Accept", "text/html")
	rec2 := httptest.NewRecorder()
	terminated := a.handleBotGuard(rec2, req2, ip, "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36")
	if !terminated || !strings.Contains(rec2.Body.String(), "sha256") {
		t.Fatal("expected PoW challenge page")
	}
}

// ---------- 3. 文件上传深度检测 ----------

func TestUploadScanDeep(t *testing.T) {
	cases := []struct {
		name    string
		content []byte
		want    bool
	}{
		{"shell.php", []byte("<?php system($_GET['c']); ?>"), true},
		{"shell.php.jpg", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0}, true},
		{"shell.phtml", []byte("plain"), true},
		{"..%2f..%2fshell.jpg", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0}, false}, // %2f 未解码文件名非目录穿越，但应继续走魔数检查
		{"../../evil.jpg", []byte("plain text not jpg"), true},
		{"fake.jpg", []byte("MZ\x90\x00 exe binary"), true},
		{"polyglot.gif", append([]byte("GIF89a"), []byte("<?php eval($_POST['x']); ?>")...), true},
	}
	for _, tc := range cases {
		v := inspectSingleUploadFile(tc.name, tc.content)
		if (v != nil && v.Danger) != tc.want {
			t.Errorf("%s: got %+v want danger=%v", tc.name, v, tc.want)
		}
	}
	// 正常小 PNG 通过
	png := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, make([]byte, 32)...)
	if v := inspectSingleUploadFile("avatar.png", png); v != nil {
		t.Fatalf("benign png flagged: %+v", v)
	}
	// multipart 端到端与请求体恢复
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="file"; filename="shell.php.jpg"`)
	h.Set("Content-Type", "application/octet-stream")
	part, _ := mw.CreatePart(h)
	part.Write([]byte("<?php system('id'); ?>"))
	mw.Close()

	req := httptest.NewRequest("POST", "/upload", bytes.NewReader(body.Bytes()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	v := ScanUploadRequest(req, 1048576)
	if v == nil || !v.Danger {
		t.Fatalf("expected multipart webshell detection, got %+v", v)
	}
	rest, _ := io.ReadAll(req.Body)
	if !bytes.Equal(rest, body.Bytes()) {
		t.Fatal("ScanUploadRequest did not restore full request body")
	}
}

// ---------- 4. 响应防泄漏与脱敏 ----------

func TestResponseGuard(t *testing.T) {
	body := []byte(`<html><body>Warning: mysql_query() SQL syntax error near 'SELECT *' at line 1</body></html>`)
	out, trig, _ := processResponseGuard(body, false)
	if len(trig) == 0 || !strings.Contains(string(out), "KWAF-MASKED") {
		t.Fatalf("expected SQL error masked: %s %v", out, trig)
	}
	_, _, _ = processResponseGuard(body, true)
	_, trigB, codeB := processResponseGuard(body, true)
	if len(trigB) == 0 || codeB == "" {
		t.Fatal("expected block verdict")
	}
	clean, trigClean, _ := processResponseGuard([]byte(`<html><body><h1>Hello World</h1><p>正常业务内容</p></body></html>`), true)
	if len(trigClean) != 0 || string(clean) == "" {
		t.Fatalf("benign HTML falsely flagged: %v", trigClean)
	}
	// 测试 3 个有效身份证号触发脱敏（生成 3 个校验位正确的身份证）
	mkID := func(base string) string {
		w := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
		codes := "10X98765432"
		sum := 0
		for i := 0; i < 17; i++ {
			sum += int(base[i]-'0') * w[i]
		}
		return base + string(codes[sum%11])
	}
	ids := mkID("11010119900101001") + " " + mkID("11010119900101002") + " " + mkID("31010119850505223")
	piiOut, piiTrig, _ := processResponseGuard([]byte(ids), false)
	if len(piiTrig) == 0 || !strings.Contains(string(piiOut), "***********") {
		t.Fatalf("expected ID card PII masking, got %s (%v)", piiOut, piiTrig)
	}
}

// ---------- 5. 蜜饵与蜜罐凭证 ----------

func TestHoneypotLinkAndHoneyCred(t *testing.T) {
	setupTempAdvEnv(t)
	cfg := DefaultConfig()
	site := &SiteConfig{Name: "test", Domains: []string{"example.com"}, Mode: "block", HasHTTPS: true}
	cfg.Sites["example.com"] = site
	cfg.Advanced.HoneypotEnabled = true
	cfg.Advanced.HoneypotTarpit = false // 单测直接走 403 快速路径
	cfg.Advanced.HoneypotBanSec = 1800

	bm := NewBanManager(filepath.Join(t.TempDir(), "bans.json"))
	el := NewEventLog(t.TempDir(), t.TempDir())
	t.Cleanup(el.Close)
	a := &App{cfg: cfg, bans: bm, events: el}
	adv := a.getAdv()
	_ = adv

	html := []byte("<html><body><h1>Welcome</h1></body></html>")
	injected, link := a.injectHoneypotHTML(html, "example.com")
	if !strings.Contains(string(injected), "/__kwaf_hp/") || !a.verifyHoneypotLink(link) {
		t.Fatalf("injected link not verifiable: %s", link)
	}
	if a.verifyHoneypotLink("/__kwaf_hp/9999999999.abcdef.forged") {
		t.Fatal("forged link accepted")
	}
	u, p := a.honeyCredentials("example.com", time.Now().Unix()/(6*3600))
	if !a.isHoneyCredentialInPayload("username="+u+"&password="+p, "example.com") {
		t.Fatal("expected honey credential recognized")
	}
	if a.isHoneyCredentialInPayload("username=admin&password=123456", "example.com") {
		t.Fatal("normal credential flagged as honey credential")
	}

	// 访问蜜饵链接 -> 封禁 IP
	req := httptest.NewRequest("GET", "http://example.com"+link, nil)
	req.RemoteAddr = "198.51.100.77:23456"
	w := httptest.NewRecorder()
	terminated := a.handleHoneypotRequest(w, req, "198.51.100.77")
	if !terminated || w.Code != 403 {
		t.Fatalf("honeypot hit should 403, code=%d", w.Code)
	}
	if _, ok := bm.CheckAndHit("198.51.100.77"); !ok {
		t.Fatal("attacker IP not banned after honeypot hit")
	}
}

// ---------- 6. API 参数画像自学习 ----------

func TestParamProfileSelfLearning(t *testing.T) {
	setupTempAdvEnv(t)
	p := newParamProfiler(filepath.Join(t.TempDir(), "profiles.json"))
	tmplA := normalizeURITemplate("/api/user/123")
	tmplB := normalizeURITemplate("/api/user/456")
	if tmplA != tmplB || tmplA != "/api/user/{num}" {
		t.Fatalf("template normalize failed: %s vs %s", tmplA, tmplB)
	}
	bcfg := DefaultConfig().Advanced
	bcfg.ParamProfileMinSamples = 20
	bcfg.ParamProfileWarmupSec = 0

	host := "example.com"
	// 训练期：纯数字 id + 正常备注（含逗号不含引号尖括号）
	for i := 0; i < 30; i++ {
		p.Learn(host, fmt.Sprintf("/api/user/%d", 100+i), map[string][]string{
			"id": {fmt.Sprint(100 + i)}, "remark": {"正常备注内容"},
		})
	}
	// 未收敛前不误报
	p2 := newParamProfiler(filepath.Join(t.TempDir(), "p2.json"))
	if r := p2.Check(host, "/api/user/1?id=1' union select", map[string][]string{"id": {"1' union select 1--"}}, bcfg); len(r) != 0 {
		t.Fatal("unconverged profile should not report anomalies")
	}
	if r := p.Check(host, "/api/user/108", map[string][]string{"id": {"108"}}, bcfg); len(r) != 0 {
		t.Fatalf("normal numeric param flagged: %v", r)
	}
	if r := p.Check(host, "/api/user/1", map[string][]string{"id": {"1' union select password from users--"}}, bcfg); len(r) == 0 {
		t.Fatal("SQLi in pure numeric profile should be flagged")
	}
	// 训练期见过引号的参数不应因单个引号误报（CharFlags 包含单引号）
	for i := 0; i < 25; i++ {
		p.Learn(host, "/api/comment/list", map[string][]string{"q": {"it's fine"}})
	}
	for _, v := range []string{"it's good"} {
		// 纯引号不匹配 exploitSQLiRe 完整结构，不会误报
		if r := p.Check(host, "/api/comment/list", map[string][]string{"q": {v}}, bcfg); len(r) != 0 {
			t.Fatalf("benign apostrophe falsely flagged: %v", r)
		}
	}
}

// ---------- 7. 灰度快照与自动熔断决策 ----------

func TestRolloutStateMachineAndSnapshotRestore(t *testing.T) {
	dir := setupTempAdvEnv(t)
	s := &rolloutSession{StartUnix: 100, DeadlineUnix: 200, ThresholdPct: 15}
	// 少量样本不触发
	s.SampleCount, s.Err5xx = 10, 10
	rb, _, _, _ := evaluateRolloutState(s, 120, 0)
	if rb {
		t.Fatal("should require min 20 samples before 5xx rollback")
	}
	s.SampleCount, s.Err5xx = 100, 30 // 30% 5xx > 15%
	rb, _, reason, rate := evaluateRolloutState(s, 120, 0)
	if !rb || rate < 29 || reason == "" {
		t.Fatalf("expected auto rollback decision, rb=%v rate=%f", rb, rate)
	}
	// 平稳到期正常结束
	s.SampleCount, s.Err5xx = 500, 5
	rb, expired, _, _ := evaluateRolloutState(s, 201, 0)
	if rb || !expired {
		t.Fatalf("healthy session should expire cleanly, rb=%v exp=%v", rb, expired)
	}

	// RestoreSnapshot 直接恢复临时目标文件内容
	tmpTarget := filepath.Join(dir, "vhost.conf")
	os.WriteFile(tmpTarget, []byte("listen 18443;"), 0644)
	snapDir := filepath.Join(dir, "snap_test")
	os.MkdirAll(filepath.Join(snapDir, "blobs"), 0700)
	os.WriteFile(filepath.Join(snapDir, "blobs", "vhost_x.conf"), []byte("listen 443 ssl;"), 0600)
	saveJSONAtomic(filepath.Join(snapDir, "meta.json"), map[string]interface{}{
		"paths": map[string]string{"vhost_x.conf": tmpTarget},
	}, 0600)
	rm := newRolloutManager(filepath.Join(dir, "rollouts"))
	rm.skipNginxCmd = true
	a := &App{cfg: DefaultConfig()}
	if err := rm.RestoreSnapshot(a, snapDir); err != nil {
		t.Fatalf("RestoreSnapshot error: %v", err)
	}
	b, _ := os.ReadFile(tmpTarget)
	if string(b) != "listen 443 ssl;" {
		t.Fatalf("file not restored: %s", b)
	}
	if !inCanary("1.2.3.4", 100) || !inCanary("1.2.3.4", 0) {
		t.Fatal("canary 100/default boundary broken")
	}
	cnt := 0
	for i := 0; i < 2000; i++ {
		if inCanary(fmt.Sprintf("10.0.%d.%d", i/256, i%256), 25) {
			cnt++
		}
	}
	if cnt < 400 || cnt > 600 {
		t.Fatalf("canary 25%% distribution skewed: %d/2000", cnt)
	}
}

// ---------- 8. 开源签名规则包（KWPK2，纯签名无加密无机器码绑定） ----------

func TestRulePackSignVerifyAndPlaintextView(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := packPayload{
		Name: "KWAF 开源测试规则包",
		Patches: []VirtualPatch{{
			ID: 1, Name: "公开测试特征", Severity: "high", Action: "block",
			Rule: `SecRule REQUEST_URI "@rx (?i)kwaf_open_test_probe" "id:9527001,phase:1,deny,status:403,msg:'KWAF-OPEN-PACK test'"`,
		}},
	}

	for _, useGzip := range []bool{false, true} {
		blob, err := CreateRulePack(payload, priv, useGzip)
		if err != nil {
			t.Fatal(err)
		}
		if string(blob[:5]) != packMagicV2 {
			t.Fatalf("magic mismatch: %s", string(blob[:5]))
		}
		out, hdr, err := OpenRulePack(blob, base64Enc(pub))
		if err != nil || len(out.Patches) != 1 || hdr.Name != payload.Name {
			t.Fatalf("roundtrip failed (gzip=%v): err=%v len=%d", useGzip, err, len(out.Patches))
		}
		wantEnc := "plain"
		if useGzip {
			wantEnc = "gzip"
		}
		if hdr.Encoding != wantEnc {
			t.Fatalf("encoding got %s want %s", hdr.Encoding, wantEnc)
		}
		// 错误公钥拒绝
		pub2, _, _ := ed25519.GenerateKey(rand.Reader)
		if _, _, err := OpenRulePack(blob, base64Enc(pub2)); err == nil {
			t.Fatal("wrong vendor public key must be rejected")
		}
		// 篡改正文拒绝
		tampered := append([]byte{}, blob...)
		tampered[len(tampered)-1] ^= 0xFF
		if _, _, err := OpenRulePack(tampered, base64Enc(pub)); err == nil {
			t.Fatal("tampered body must fail signature verification")
		}
	}

	// 旧格式 KWPK1 明确拒绝
	if _, _, err := OpenRulePack([]byte("KWPK1\x00\x00\x00\x02{}"), base64Enc(pub)); err == nil {
		t.Fatal("legacy KWPK1 magic should be rejected")
	}

	// 危险规则校验拒绝
	bad := payload
	bad.Patches = []VirtualPatch{{Name: "bad", Action: "block", Rule: `SecRuleEngine Off`}}
	if _, err := CreateRulePack(bad, priv, false); err == nil {
		t.Fatal("dangerous SecRuleEngine Off must be rejected")
	}

	// 明文 JSON 三种格式解析
	arrJSON, _ := json.Marshal(payload.Patches)
	objJSON, _ := json.Marshal(payload)
	for _, raw := range [][]byte{arrJSON, objJSON} {
		p, err := parsePlainRuleJSON(raw)
		if err != nil || len(p.Patches) != 1 {
			t.Fatalf("parsePlainRuleJSON failed: err=%v", err)
		}
	}

	// 验证规则包热加载进入内存引擎，且通过 /api/packs/view 可随时查看完整明文
	setupTempAdvEnv(t)
	packDir := filepath.Join(t.TempDir(), "packs")
	packDirPath.Store(packDir)
	defer packDirPath.Store("")
	defer packPatchStore.Store([]VirtualPatch(nil))
	os.MkdirAll(packDir, 0700)
	blob, err := CreateRulePack(payload, priv, true)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(packDir, "open.kwafpack"), blob, 0644)
	cfg := DefaultConfig()
	cfg.Advanced.PackVendorPubKey = base64Enc(pub)
	cfg.Normalize()
	a := &App{cfg: cfg, engine: NewEngineManager()}
	np, nr, err := a.reloadRulePacks()
	if err != nil || np != 1 || nr != 1 {
		t.Fatalf("reloadRulePacks failed: np=%d nr=%d err=%v", np, nr, err)
	}
	if len(cfg.VirtualPatches) != 0 {
		t.Fatal("pack rules must not pollute config.json VirtualPatches")
	}
	req := httptest.NewRequest("GET", "/foo?x=kwaf_open_test_probe", nil)
	res, ierr := a.engine.InspectRequest(req, 1048576)
	if ierr != nil {
		t.Fatalf("inspect error: %v", ierr)
	}
	if res.interrupted == nil {
		t.Fatal("active pack rule should block attack probe in memory")
	}
	res.Close()

	viewReq := httptest.NewRequest("POST", "/api/packs/view", strings.NewReader(`{"filename":"open.kwafpack"}`))
	viewRec := httptest.NewRecorder()
	a.handleLicensePackAdmin(viewRec, viewReq)
	var viewRes struct {
		OK      bool           `json:"ok"`
		Patches []VirtualPatch `json:"patches"`
	}
	if err := json.Unmarshal(viewRec.Body.Bytes(), &viewRes); err != nil || !viewRes.OK || len(viewRes.Patches) != 1 || viewRes.Patches[0].Rule != payload.Patches[0].Rule {
		t.Fatalf("/api/packs/view did not return full plaintext rules: %s", viewRec.Body.String())
	}
}

func base64Enc(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// ---------- 9. 补丁工厂泛化与误报回放 ----------

func TestPatchFactoryGenerateAndReplay(t *testing.T) {
	cfg := DefaultConfig()
	s := trafficSample{
		Method: "GET", Host: "example.com",
		URI: "/index.php?id=1'%20union%20select%20username,password%20from%20users--",
	}
	rule, fam, pat, err := generateSecLangFromSample(cfg, s, "")
	if err != nil || rule == "" || fam == "" || pat == "" {
		t.Fatalf("generateSecLang failed: err=%v rule=%s", err, rule)
	}
	if err := validateVirtualPatchRule(rule); err != nil {
		t.Fatalf("generated rule invalid per rule_guard: %v", err)
	}
	bench := benchmarkRegexSafety(pat)
	if !bench.Passed || !bench.Compiled {
		t.Fatalf("regex benchmark failed: %+v", bench)
	}
	// 嵌套量词 ReDoS 拒绝
	if err := validateRegexSafety(`(a+)+$`); err == nil {
		t.Fatal("ReDoS nested quantifier should be rejected")
	}
	box, err := buildStandaloneRuleBox(rule)
	if err != nil {
		t.Fatalf("standalone box compile failed: %v", err)
	}
	// 独立候选盒命中攻击、不误伤正常请求
	attackReq := httptest.NewRequest("GET", s.URI, nil)
	attackReq.RemoteAddr = "1.2.3.4:5555"
	res, err := inspectWithBox(box, attackReq, 1048576)
	if err != nil || res.interrupted == nil {
		t.Fatalf("candidate rule did not catch attack sample: err=%v", err)
	}
	res.Close()

	allowed := []trafficSample{
		{Method: "GET", Host: "example.com", URI: "/index.php?id=1&page=2"},
		{Method: "GET", Host: "example.com", URI: "/news/123.html"},
		{Method: "GET", Host: "example.com", URI: "/search?q=golang+web+framework"},
	}
	rep := replayCandidateAgainstAllowed(box, nil, allowed, 1048576)
	if rep["false_positives"].(int) != 0 {
		t.Fatalf("false positives on benign traffic: %+v", rep)
	}
}

func TestClusterFederationHMACAuthAndSync(t *testing.T) {
	setupTempAdvEnv(t)
	bm := NewBanManager(filepath.Join(t.TempDir(), "bans.json"))
	el := NewEventLog(t.TempDir(), t.TempDir())
	defer el.Close()
	cfg := DefaultConfig()
	cfg.Normalize()
	cfg.Advanced.ClusterEnabled = true
	cfg.Advanced.ClusterListen = "127.0.0.1:0"
	cfg.Advanced.ClusterToken = "cluster-shared-secret-999"
	cfg.Advanced.ClusterNodeName = "node-A"
	a := &App{cfg: cfg, bans: bm, events: el}
	setClusterOwnerApp(a)
	cm := newClusterManager()
	a.adv = &AdvancedModules{cluster: cm} // 直接注入，避免 getAdv once 与 setClusterOwnerApp 冲突
	a.advOnce.Do(func() {})
	a.adv.cluster.ApplyConfig(cfg)
	defer cm.ApplyConfig(&Config{Advanced: AdvancedConfig{ClusterEnabled: false}})

	cm.mu.Lock()
	addr := cm.addr
	cm.mu.Unlock()
	if addr == "" || strings.HasSuffix(addr, ":0") {
		t.Fatalf("cluster listener address invalid: %s", addr)
	}
	baseURL := "http://" + addr
	// 未签名裸请求必须被拒绝（401）
	resp, err := http.Get(baseURL + "/fed/bans")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("unsigned federation request should get 401, got %d", resp.StatusCode)
	}
	// 签名请求测试连接与封禁同步
	pingRes, err := a.callClusterPeer(baseURL, cfg.Advanced.ClusterToken, "GET", "/fed/ping", nil)
	if err != nil || pingRes["ok"] != true {
		t.Fatalf("signed ping failed: %v %v", err, pingRes)
	}
	bm.Add("203.0.113.200", 600, "SQLi 扫描", "web")
	bansRes, err := a.callClusterPeer(baseURL, cfg.Advanced.ClusterToken, "GET", "/fed/bans", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(bansRes["bans"].([]interface{})) < 1 {
		t.Fatal("expected exported bans")
	}
	// 向节点下发封禁
	_, err = a.callClusterPeer(baseURL, cfg.Advanced.ClusterToken, "POST", "/fed/receive", map[string]interface{}{
		"type": "ban", "ip": "198.51.100.99", "sec": 600, "reason": "群控协同攻击",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bm.CheckAndHit("198.51.100.99"); !ok {
		t.Fatal("federated ban not applied locally")
	}
}

func TestTLSFPStoreQueryAndRecent(t *testing.T) {
	st := newTLSFPStore()
	st.Put("203.0.113.7:51234", &clientTLSFP{JA4: "t13d_old", JA3Hash: "aaa"})
	time.Sleep(20 * time.Millisecond)
	st.Put("203.0.113.7:52001", &clientTLSFP{JA4: "t13d_new", JA3Hash: "bbb"})
	st.Put("198.51.100.2:44311", &clientTLSFP{JA4: "t12d_other", JA3Hash: "ccc"})

	// 按 ip:port 精确查询
	if fp := st.Query("203.0.113.7:51234"); fp == nil || fp.JA4 != "t13d_old" || fp.RemoteAddr != "203.0.113.7:51234" {
		t.Fatalf("exact query failed: %+v", fp)
	}
	// 按裸 IP 查询应返回最近一条
	if fp := st.Query("203.0.113.7"); fp == nil || fp.JA4 != "t13d_new" {
		t.Fatalf("by-ip query should return latest record, got: %+v", fp)
	}
	if fp := st.Query("10.255.255.254"); fp != nil {
		t.Fatalf("unexpected fingerprint for unknown IP: %+v", fp)
	}
	items := st.Recent(10)
	if len(items) != 3 {
		t.Fatalf("expected 3 recent items, got %d", len(items))
	}
	if items[0].JA4 != "t12d_other" || items[1].JA4 != "t13d_new" {
		t.Fatalf("recent items not sorted by LastSeen desc: %+v", items)
	}

	p := newParamProfiler(filepath.Join(t.TempDir(), "p.json"))
	p.stats["a"] = &paramStat{Host: "a.com", Template: "/", Samples: 60}
	if stMap := p.StatsSummary(50); stMap["converged_est"].(int) != 1 {
		t.Fatalf("custom minSamples threshold not applied: %+v", stMap)
	}
	if stMap := p.StatsSummary(); stMap["converged_est"].(int) != 0 {
		t.Fatalf("default 100 threshold should not count 60-sample param: %+v", stMap)
	}
}
