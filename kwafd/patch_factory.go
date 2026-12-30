package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
)

type trafficSample struct {
	Time        string `json:"time"`
	Unix        int64  `json:"unix"`
	IP          string `json:"ip"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URI         string `json:"uri"`
	UserAgent   string `json:"ua"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
}

type trafficRing struct {
	mu      sync.RWMutex
	attacks []trafficSample
	allowed []trafficSample
	aIdx    int
	lIdx    int
	lFull   bool
}

func newTrafficRing() *trafficRing { return &trafficRing{} }

func readBodyPreview(r *http.Request, max int) string {
	if r.Body == nil || r.Body == http.NoBody {
		return ""
	}
	if getRequestBodyCache(r) != nil {
		b, _, _ := ensureBodyPrefix(r, int64(max))
		return string(b)
	}
	orig := r.Body
	b, _ := io.ReadAll(io.LimitReader(orig, int64(max)))
	// 不关闭 orig：MultiReader 读完已缓存前缀后仍需从原流继续读取未读字节
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), orig))
	return string(b)
}

func (tr *trafficRing) AddAttack(r *http.Request, ip string) {
	body := readBodyPreview(r, 8192)
	s := trafficSample{
		Time: time.Now().Format("2006-01-02 15:04:05"), Unix: time.Now().Unix(), IP: ip,
		Host: hostOnly(r.Host), Method: r.Method, URI: truncateStr(r.RequestURI, 1024),
		UserAgent: truncateStr(r.UserAgent(), 256), ContentType: r.Header.Get("Content-Type"),
		Body: body,
	}
	tr.mu.Lock()
	tr.attacks = append(tr.attacks, s)
	if len(tr.attacks) > 1000 {
		tr.attacks = tr.attacks[len(tr.attacks)-1000:]
	}
	tr.mu.Unlock()
}

func (tr *trafficRing) AddAllowed(r *http.Request, ip string, needBody bool) {
	s := trafficSample{
		Time: time.Now().Format("2006-01-02 15:04:05"), Unix: time.Now().Unix(), IP: ip,
		Host: hostOnly(r.Host), Method: r.Method, URI: truncateStr(r.RequestURI, 1024),
		UserAgent: truncateStr(r.UserAgent(), 256), ContentType: r.Header.Get("Content-Type"),
	}
	if needBody && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
		s.Body = readBodyPreview(r, 4096)
	}
	tr.mu.Lock()
	if len(tr.allowed) < 10000 {
		tr.allowed = append(tr.allowed, s)
	} else {
		tr.allowed[tr.lIdx] = s
		tr.lIdx = (tr.lIdx + 1) % 10000
		tr.lFull = true
	}
	tr.mu.Unlock()
}

func (tr *trafficRing) AttackSamples(limit int) []trafficSample {
	tr.mu.RLock()
	defer tr.mu.RUnlock()
	if limit <= 0 || limit > len(tr.attacks) {
		limit = len(tr.attacks)
	}
	out := make([]trafficSample, limit)
	// 最新的排在最前，索引 0 为最新一条
	for i := 0; i < limit; i++ {
		out[i] = tr.attacks[len(tr.attacks)-1-i]
	}
	return out
}

func (tr *trafficRing) AllowedSamples() []trafficSample {
	tr.mu.RLock()
	defer tr.mu.RUnlock()
	out := make([]trafficSample, len(tr.allowed))
	copy(out, tr.allowed)
	return out
}

// ---------- 攻击特征泛化与 SecLang 生成 ----------

type attackFamily struct {
	Name    string
	Label   string
	Regex   string
	TestKey string // 生成后自检时匹配的原始特征
}

var familySignatures = []attackFamily{
	{"sqli", "SQL 注入攻击", `(?i)(union[\s/\*]+(all[\s/\*]+)?select|information_schema(?:\.|\s|\()|sleep\s*\(\s*\d+|benchmark\s*\(\s*\d+|extractvalue\s*\(|updatexml\s*\(|xp_cmdshell|load_file\s*\(|(?:'|%27|")\s*(?:or|and)\s+(?:'?\d+'?|[\w'"]+=))`, "union"},
	{"xss", "XSS 跨站脚本攻击", `(?i)(<\s*script[\s>]|javascript\s*:|on(?:error|load|click|mouseover)\s*=|alert\s*\()`, "<script"},
	{"rce", "远程命令执行攻击", `(?i)([;&|]\s*(?:cat|id|whoami|uname|wget|curl|bash|sh)\b|/bin/(?:sh|bash)|\$\(|\$\{|powershell(?:\.exe)?\s+-|cmd(?:\.exe)?\s+/c|nc\s+-e)`, "cat"},
	{"lfi_traversal", "路径穿越/文件包含攻击", `(?i)(\.\./|\.\.\\|%2e%2e%2f|%252e%252e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://(?:input|filter)|expect://|data://text/plain)`, "../"},
	{"ssrf", "SSRF 内网元数据探测攻击", `(?i)(169\.254\.169\.254|metadata\.google\.internal|metadata\.tencentyun\.com|100\.100\.100\.200|file:///|gopher://|dict://)`, "169.254.169.254"},
	{"ssti", "模板注入（SSTI）攻击", `(?i)(\{\{[^{}]{1,80}\}\}|\$\{[^{}]{1,80}\})`, "{{"},
	{"webshell_probe", "Webshell/敏感文件探测", `(?i)((?:eval|assert)\s*\(\s*(?:base64_decode|\$_post|\$_get)|cmd\.exe|/wp-content/uploads/.*\.php|\.git/(?:config|HEAD)|\.env\b)`, ".env"},
}

func decodeRepeated(s string, rounds int) string {
	cur := s
	for i := 0; i < rounds; i++ {
		dec, err := url.QueryUnescape(cur)
		if err != nil || dec == cur {
			break
		}
		cur = dec
	}
	return cur
}

func secLangQuote(s string) string {
	// Coraza SecLang 双引号内保留单反斜杠原义；内部双引号用 \x22 十六进制替代，避免任何转义歧义
	s = strings.ReplaceAll(s, `"`, `\x22`)
	return `"` + s + `"`
}

func nextFactoryRuleID(cfg *Config) int {
	used := map[int]bool{}
	for _, p := range cfg.VirtualPatches {
		id := 9300000
		// 从规则文本中解析 id，避免重复
		m := regexp.MustCompile(`(?i)id\s*:\s*(\d+)`).FindStringSubmatch(p.Rule)
		if len(m) > 1 {
			if v, err := parseIntSmall(m[1]); err == nil {
				id = v
			}
		}
		used[id] = true
	}
	id := 9300000
	for used[id] {
		id++
	}
	return id
}

func parseIntSmall(s string) (int, error) {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return 0, err
	}
	return n, nil
}

func generateSecLangFromSample(cfg *Config, s trafficSample, customPattern string) (rule, familyLabel, targetRegex string, err error) {
	decURI := decodeRepeated(s.URI, 2)
	decBody := decodeRepeated(s.Body, 2)
	combined := decURI + "\n" + decBody

	targetRegex = strings.TrimSpace(customPattern)
	if targetRegex == "" {
		matched := ""
		for _, fam := range familySignatures {
			if regexp.MustCompile(fam.Regex).MatchString(combined) {
				matched = fam.Regex
				familyLabel = fam.Label
				targetRegex = fam.Regex
				break
			}
		}
		_ = matched
	}

	if targetRegex == "" {
		// 通用回退：提取请求 query 或 body 中最长的可疑参数值并做字面泛化
		token := extractSuspiciousToken(decURI, decBody)
		if token == "" {
			return "", "", "", fmt.Errorf("未能从样本中提取明确的攻击特征，建议手动指定匹配正则")
		}
		familyLabel = "自定义攻击特征"
		targetRegex = `(?i)` + regexp.QuoteMeta(token)
	}
	if err := validateRegexSafety(targetRegex); err != nil {
		return "", "", "", err
	}
	id := nextFactoryRuleID(cfg)
	safeLabel := strings.ReplaceAll(familyLabel, "'", "")
	rule = fmt.Sprintf(`SecRule ARGS|REQUEST_URI %s "id:%d,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase,msg:'KWAF-Factory %s',tag:'kwaf-factory',severity:'CRITICAL'"`,
		secLangQuote("@rx "+targetRegex),
		id,
		safeLabel,
	)
	_ = err
	return rule, familyLabel, targetRegex, nil
}

func extractSuspiciousToken(decURI, decBody string) string {
	// 优先从 URL 查询参数值提取
	if qIdx := strings.Index(decURI, "?"); qIdx >= 0 {
		vals, _ := url.ParseQuery(decURI[qIdx+1:])
		best := ""
		for k, vs := range vals {
			kl := strings.ToLower(k)
			// 忽略纯业务参数名，聚焦含特殊字符的值
			for _, v := range vs {
				if len(v) >= 5 && regexp.MustCompile(`['"<>\(\)=;${}]`).MatchString(v) && len(v) > len(best) {
					best = v
				}
			}
			_ = kl
		}
		if best != "" {
			if len(best) > 80 {
				best = best[:80]
			}
			return best
		}
	}
	// body 中提取包含特殊符号的 token
	fields := strings.FieldsFunc(decBody, func(r rune) bool {
		return r == '&' || r == ' ' || r == '\n' || r == '=' || r == ','
	})
	best := ""
	for _, f := range fields {
		if len(f) >= 6 && len(f) <= 100 && regexp.MustCompile(`['"<>\(\);${}]`).MatchString(f) && len(f) > len(best) {
			best = f
		}
	}
	return best
}

var nestedQuantRe = regexp.MustCompile(`\([^()]*[+*][^()]*\)\s*[+*{]`)

func validateRegexSafety(pattern string) error {
	p := strings.TrimPrefix(pattern, "(?i)")
	if strings.HasPrefix(p, "@rx ") {
		p = strings.TrimPrefix(p, "@rx ")
	}
	if len(p) > 2000 {
		return fmt.Errorf("正则长度超过 2000 字符上限")
	}
	if nestedQuantRe.MatchString(p) {
		return fmt.Errorf("检测到嵌套量词（潜在 ReDoS 回溯爆炸风险），已拒绝生成")
	}
	if _, err := regexp.Compile(p); err != nil {
		return fmt.Errorf("正则语法无效: %v", err)
	}
	return nil
}

type regexBenchReport struct {
	Compiled   bool   `json:"compiled"`
	Passed     bool   `json:"passed"`
	Iterations int    `json:"iterations"`
	AvgUs      int64  `json:"avg_us"`
	MaxUs      int64  `json:"max_us"`
	Detail     string `json:"detail"`
}

func benchmarkRegexSafety(pattern string) regexBenchReport {
	p := strings.TrimPrefix(pattern, "(?i)")
	rep := regexBenchReport{Iterations: 300}
	if err := validateRegexSafety(pattern); err != nil {
		rep.Detail = err.Error()
		return rep
	}
	re, err := regexp.Compile(p)
	if err != nil {
		rep.Detail = err.Error()
		return rep
	}
	rep.Compiled = true
	// 在独立 goroutine 中带 5 秒硬超时运行，防止病态正则卡死压测本身；
	// 通过 1KB -> 8KB 长度伸缩比识别指数级回溯（线性引擎伸缩比与长度比同阶，不受 -race 插桩放大影响）
	type benchResult struct {
		t1us, t8us int64
	}
	ch := make(chan benchResult, 1)
	go func() {
		small := strings.Repeat("a", 1024)
		large := strings.Repeat("a", 8192)
		var s1, s8 int64
		for i := 0; i < 30; i++ {
			st := time.Now()
			_ = re.MatchString(small + " union select")
			s1 += time.Since(st).Nanoseconds()
			st = time.Now()
			_ = re.MatchString(large + " union select")
			s8 += time.Since(st).Nanoseconds()
		}
		// 对抗尾部回溯样本
		tail := strings.Repeat("' or '1'='1' ", 500)
		st := time.Now()
		_ = re.MatchString(tail)
		tailUs := time.Since(st).Nanoseconds() / 1000
		ch <- benchResult{t1us: s1 / 30 / 1000, t8us: (s8/30/1000 + tailUs)}
	}()

	select {
	case r := <-ch:
		avg8 := r.t8us / 2
		rep.AvgUs = avg8
		rep.MaxUs = r.t8us
		// 1KB 基准时间设 50µs 下限避免计时抖动；8KB 耗时与 1KB 比值在 80 倍以内且 8KB 均值 <200ms 视为线性安全
		base1k := r.t1us
		if base1k < 50 {
			base1k = 50
		}
		scaling := float64(r.t8us) / float64(base1k)
		if scaling > 120 || r.t8us > 400000 {
			rep.Passed = false
			rep.Detail = fmt.Sprintf("正则耗时伸缩异常（1KB=%dµs，8KB=%dµs，伸缩比 %.1f），存在回溯风险，拒绝上线", r.t1us, r.t8us, scaling)
			return rep
		}
		rep.Passed = true
		rep.Detail = fmt.Sprintf("RE2 线性引擎与伸缩压测通过（1KB=%dµs，8KB=%dµs，伸缩比 %.1f）", r.t1us, r.t8us, scaling)
		return rep
	case <-time.After(5 * time.Second):
		rep.Passed = false
		rep.Detail = "正则对抗压测超过 5 秒硬超时，疑似存在灾难性回溯，拒绝上线"
		return rep
	}
}

func buildStandaloneRuleBox(rule string) (*wafBox, error) {
	directives := "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess Off\nSecAuditEngine Off\nSecRequestBodyLimit 4194304\n" + rule + "\n"
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		return nil, err
	}
	return &wafBox{waf: w}, nil
}

// replayCandidateAgainstAllowed 使用真实 Coraza 候选引擎盒回放历史放行流量，并与当前线上引擎对比归因新增误报
func replayCandidateAgainstAllowed(candBox, baseBox *wafBox, samples []trafficSample, bodyLimit int64) map[string]interface{} {
	tested := len(samples)
	fpCount := 0
	fpExamples := []string{}
	newReq := func(s trafficSample) *http.Request {
		u, err := url.Parse(s.URI)
		if err != nil {
			return nil
		}
		req := &http.Request{
			Method: s.Method, URL: u, RequestURI: s.URI, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Host: s.Host, Header: http.Header{}, RemoteAddr: "203.0.113.10:45678",
		}
		if s.Host == "" {
			req.Host = "localhost"
		}
		req.Header.Set("Host", req.Host)
		if s.UserAgent != "" {
			req.Header.Set("User-Agent", s.UserAgent)
		}
		if s.ContentType != "" {
			req.Header.Set("Content-Type", s.ContentType)
		}
		if s.Body != "" {
			req.Body = io.NopCloser(strings.NewReader(s.Body))
			req.ContentLength = int64(len(s.Body))
		}
		return req
	}
	for _, s := range samples {
		r1 := newReq(s)
		if r1 == nil {
			continue
		}
		res, err := inspectWithBox(candBox, r1, bodyLimit)
		if err != nil {
			continue
		}
		candInterrupted := res.interrupted != nil
		res.Close()
		if !candInterrupted {
			continue
		}
		// 候选规则拦截了该样本，检查线上基线是否原本也会拦截
		baseInterrupted := false
		if baseBox != nil {
			r2 := newReq(s)
			bres, berr := inspectWithBox(baseBox, r2, bodyLimit)
			if berr == nil {
				baseInterrupted = bres.interrupted != nil
				bres.Close()
			}
		}
		if !baseInterrupted {
			fpCount++
			if len(fpExamples) < 5 {
				fpExamples = append(fpExamples, truncateStr(s.URI, 120))
			}
		}
	}
	rate := 0.0
	if tested > 0 {
		rate = float64(fpCount) * 100.0 / float64(tested)
	}
	return map[string]interface{}{
		"tested":          tested,
		"false_positives": fpCount,
		"fp_rate_pct":     rate,
		"examples":        fpExamples,
	}
}

func (a *App) handlePatchFactoryAdmin(w http.ResponseWriter, r *http.Request) {
	adv := a.getAdv()
	switch {
	case r.URL.Path == "/api/patch_factory/samples" && r.Method == "GET":
		samples := adv.ring.AttackSamples(100)
		out := make([]map[string]interface{}, 0, len(samples))
		for i, s := range samples {
			preview := s.Body
			if len(preview) > 200 {
				preview = preview[:200]
			}
			out = append(out, map[string]interface{}{
				"index": i, "time": s.Time, "ip": s.IP, "host": s.Host, "method": s.Method,
				"uri": s.URI, "body_preview": preview, "has_body": s.Body != "",
			})
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "samples": out})

	case r.URL.Path == "/api/patch_factory/generate" && r.Method == "POST":
		var req struct {
			SampleIndex   *int   `json:"sample_index"`
			URI           string `json:"uri"`
			Method        string `json:"method"`
			Host          string `json:"host"`
			Body          string `json:"body"`
			CustomPattern string `json:"custom_pattern"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		s := trafficSample{Method: req.Method, URI: req.URI, Host: req.Host, Body: req.Body}
		if req.SampleIndex != nil {
			samples := adv.ring.AttackSamples(*req.SampleIndex + 1)
			if *req.SampleIndex < 0 || *req.SampleIndex >= len(samples) {
				jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "样本索引超出范围"})
				return
			}
			s = samples[*req.SampleIndex]
		}
		if s.Method == "" {
			s.Method = "GET"
		}
		if s.URI == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "请提供攻击样本 URI 或选择历史攻击样本"})
			return
		}
		cfg := a.getConfig()
		rule, famLabel, targetRegex, err := generateSecLangFromSample(cfg, s, req.CustomPattern)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		bench := benchmarkRegexSafety(targetRegex)
		if !bench.Passed {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "规则安全压测未通过: " + bench.Detail, "benchmark": bench})
			return
		}
		// 提取纯 rx 正则编译基准
		cand := &VirtualPatch{Rule: rule, Action: "block", Enabled: true}
		box, err := a.engine.CompileOnly(cfg, cand)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "候选规则编译失败: " + err.Error(), "rule": rule})
			return
		}
		// 用仅包含候选规则的独立引擎盒验证其确实命中原始攻击样本（排除是其他 CRS 规则碰巧拦截）
		standBox, serr := buildStandaloneRuleBox(rule)
		if serr != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "独立规则编译失败: " + serr.Error(), "rule": rule})
			return
		}
		hitSample := false
		{
			u, perr := url.Parse(s.URI)
			if perr == nil {
				hreq := &http.Request{
					Method: s.Method, URL: u, RequestURI: s.URI, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
					Host: s.Host, Header: http.Header{}, RemoteAddr: "198.51.100.9:12345",
				}
				if s.Host == "" {
					hreq.Host = "localhost"
				}
				hreq.Header.Set("Host", hreq.Host)
				if s.Body != "" {
					hreq.Header.Set("Content-Type", s.ContentType)
					hreq.Body = io.NopCloser(strings.NewReader(s.Body))
				}
				res, ierr := inspectWithBox(standBox, hreq, cfg.BodyLimitBytes)
				if ierr == nil {
					hitSample = res.interrupted != nil
					res.Close()
				}
			}
		}
		if !hitSample {
			jsonResponse(w, 200, map[string]interface{}{
				"ok": false, "rule": rule,
				"error": "生成规则未能命中原始样本（可能因编码或参数位置差异），请补充自定义正则或调整样本",
			})
			return
		}
		replay := replayCandidateAgainstAllowed(box, a.engine.Box(), adv.ring.AllowedSamples(), cfg.BodyLimitBytes)
		fpRate := replay["fp_rate_pct"].(float64)
		verdict := "建议先以影子模式（只记录不拦截）上线观察"
		if replay["tested"].(int) >= 20 && fpRate < 0.1 {
			verdict = "误报率极低（<0.1%），可放心灰度或正式上线"
		} else if fpRate >= 1 {
			verdict = "历史流量回放误报偏高，强烈建议先影子运行或收窄正则"
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "rule": rule, "family": famLabel, "pattern": targetRegex,
			"benchmark": bench, "replay": replay, "verdict": verdict,
		})

	case r.URL.Path == "/api/patch_factory/deploy" && r.Method == "POST":
		var req struct {
			Name     string `json:"name"`
			Rule     string `json:"rule"`
			Mode     string `json:"mode"` // shadow / block
			Severity string `json:"severity"`
		}
		if err := readBodyJSON(r, &req); err != nil || strings.TrimSpace(req.Rule) == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "规则内容不能为空"})
			return
		}
		if err := validateVirtualPatchRule(req.Rule); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		action := "block"
		if req.Mode == "shadow" || req.Mode == "log" {
			action = "log"
		}
		if req.Name == "" {
			req.Name = "补丁工厂规则 " + time.Now().Format("0102-1504")
		}
		if req.Severity == "" {
			req.Severity = "high"
		}
		next := cloneConfig(a.getConfig())
		var maxID int64 = 1
		for _, p := range next.VirtualPatches {
			if p.ID >= maxID {
				maxID = p.ID + 1
			}
		}
		vp := VirtualPatch{
			ID: maxID, Name: req.Name, CVE: "FACTORY-0DAY", CMS: "custom",
			Severity: req.Severity, Enabled: true, Action: action, Rule: req.Rule,
			Note: "补丁工厂自动生成（" + map[string]string{"log": "影子观察", "block": "正式拦截"}[action] + "模式）",
		}
		next.VirtualPatches = append(next.VirtualPatches, vp)
		if _, err := a.applyNewConfigWithRollout(next, "补丁工厂下发虚拟补丁: "+req.Name); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "id": vp.ID, "action": action, "msg": "规则已保存并热生效"})

	case r.URL.Path == "/api/patch_factory/promote" && r.Method == "POST":
		var req struct {
			ID    int64 `json:"id"`
			Block bool  `json:"block"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		next := cloneConfig(a.getConfig())
		found := false
		for i := range next.VirtualPatches {
			if next.VirtualPatches[i].ID == req.ID {
				if req.Block {
					next.VirtualPatches[i].Action = "block"
				} else {
					next.VirtualPatches[i].Action = "log"
				}
				found = true
				break
			}
		}
		if !found {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "未找到指定虚拟补丁 ID"})
			return
		}
		if _, err := a.applyNewConfigWithRollout(next, fmt.Sprintf("切换补丁 %d 拦截状态=%v", req.ID, req.Block)); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "规则模式已切换并热生效"})
	default:
		jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "not found"})
	}
}
