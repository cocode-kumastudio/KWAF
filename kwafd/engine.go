package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

type wafBox struct {
	waf         coraza.WAF
	crsVersion  string
	ruleFiles   int
	customCount int
}

type RuleMatch struct {
	RuleID int    `json:"rule_id"`
	Msg    string `json:"msg"`
}

type InspectResult struct {
	tx          types.Transaction
	interrupted *types.Interruption
	matches     []RuleMatch
}

func (r *InspectResult) Close() {
	if r != nil && r.tx != nil {
		r.tx.Close()
	}
}

type EngineManager struct {
	box       atomic.Pointer[wafBox]
	shadowBox atomic.Pointer[wafBox]
	mu        sync.Mutex
	lastMu    sync.RWMutex
	lastOK    bool
	lastErr   string
}

func NewEngineManager() *EngineManager {
	return &EngineManager{}
}

func (em *EngineManager) LastStatus() (bool, string) {
	em.lastMu.RLock()
	defer em.lastMu.RUnlock()
	return em.lastOK, em.lastErr
}

func (em *EngineManager) setStatus(ok bool, errStr string) {
	em.lastMu.Lock()
	em.lastOK = ok
	em.lastErr = errStr
	em.lastMu.Unlock()
}

func (em *EngineManager) Box() *wafBox {
	return em.box.Load()
}

func (em *EngineManager) Swap(box *wafBox) {
	em.box.Store(box)
	em.setStatus(true, "")
}

func (em *EngineManager) CompileOnly(cfg *Config, candidatePatch *VirtualPatch) (*wafBox, error) {
	return buildWAFBox(cfg, candidatePatch)
}

func (em *EngineManager) Apply(cfg *Config) error {
	em.mu.Lock()
	defer em.mu.Unlock()
	box, err := buildWAFBox(cfg, nil)
	if err != nil {
		em.setStatus(false, err.Error())
		return err
	}
	em.box.Store(box)
	em.ApplyShadow(cfg)
	em.setStatus(true, "")
	return nil
}

// ApplyShadow 编译并热替换影子规则盒；未启用或无影子规则时清空影子盒（返回 nil 表示当前无影子规则）。
func (em *EngineManager) ApplyShadow(cfg *Config) error {
	if !cfgNeedsShadowBox(cfg) {
		em.shadowBox.Store(nil)
		return nil
	}
	sbox, err := buildShadowWAFBox(cfg)
	if err != nil {
		return err
	}
	em.shadowBox.Store(sbox)
	return nil
}

func buildWAFBox(cfg *Config, candidatePatch *VirtualPatch) (*wafBox, error) {
	return buildWAFBoxMode(cfg, candidatePatch, false)
}

func buildShadowWAFBox(cfg *Config) (*wafBox, error) {
	return buildWAFBoxMode(cfg, nil, true)
}

func buildWAFBoxMode(cfg *Config, candidatePatch *VirtualPatch, shadowBox bool) (*wafBox, error) {
	crsSetup := filepath.Join(CRSDir, "crs-setup.conf")
	if _, err := os.Stat(crsSetup); err != nil {
		crsSetup = filepath.Join(CRSDir, "crs-setup.conf.example")
	}
	crsRules := listConfFiles(filepath.Join(CRSDir, "rules"))
	if len(crsRules) == 0 {
		return nil, errors.New("未找到 OWASP CRS 规则文件（/www/server/kwaf/crs/rules/*.conf）")
	}
	crsVer := detectCRSVersion(crsSetup)

	bodyLimit := cfg.BodyLimitBytes
	if bodyLimit < 65536 {
		bodyLimit = 65536
	}

	var sb strings.Builder
	sb.WriteString("SecRuleEngine On\n")
	sb.WriteString("SecRequestBodyAccess On\n")
	sb.WriteString("SecResponseBodyAccess Off\n")
	sb.WriteString("SecAuditEngine Off\n")
	sb.WriteString("SecDebugLogLevel 0\n")
	sb.WriteString("SecDataDir /tmp/\n")
	sb.WriteString(fmt.Sprintf("SecRequestBodyInMemoryLimit 131072\n"))
	sb.WriteString(fmt.Sprintf("SecRequestBodyLimit %d\n", bodyLimit))
	if cfg.BodyLimitAction == "reject" && !shadowBox {
		sb.WriteString("SecRequestBodyLimitAction Reject\n")
	} else {
		sb.WriteString("SecRequestBodyLimitAction ProcessPartial\n")
	}
	sb.WriteString("Include " + strconv.Quote(crsSetup) + "\n")
	sb.WriteString("SecRuleEngine On\n")
	pl := cfg.CRSParanoiaLevel
	if pl < 1 || pl > 4 {
		pl = 1
	}
	// 在 CRS 规则文件（901-initialization 会检测变量是否已定义）之前显式设定阻断/检测严格度
	sb.WriteString(fmt.Sprintf("SecAction \"id:900995,phase:1,pass,nolog,setvar:'tx.blocking_paranoia_level=%d',setvar:'tx.detection_paranoia_level=%d'\"\n", pl, pl))
	if !shadowBox {
		sb.WriteString(buildExceptionSecLang(cfg))
		sb.WriteString(buildShadowDisableSecLang(cfg))
		sb.WriteString(buildTechStackPruneSecLang(cfg))
	}
	for _, f := range crsRules {
		sb.WriteString("Include " + strconv.Quote(f) + "\n")
	}
	// 误报治理：仅移除指定 CRS 规则，后加载的自定义规则与虚拟补丁不受影响
	for _, rid := range cfg.CRSDisabledRules {
		if rid > 0 && rid < 1000000 {
			sb.WriteString(fmt.Sprintf("SecRuleRemoveById %d\n", rid))
		}
	}
	if !shadowBox {
		for _, f := range listConfFiles(CustomRulesDir) {
			sb.WriteString("Include " + strconv.Quote(f) + "\n")
		}
	}
	for _, p := range cfg.VirtualPatches {
		if !p.Enabled || strings.TrimSpace(p.Rule) == "" {
			continue
		}
		if !shadowBox && p.Shadow {
			continue
		}
		if shadowBox && !p.Shadow {
			continue
		}
		act := p.Action
		if shadowBox {
			act = "block"
		}
		sb.WriteString("\n# KWAF virtual patch: " + sanitizeComment(p.Name+" "+p.CVE) + "\n")
		sb.WriteString(normalizeRuleForAction(p.Rule, act) + "\n")
	}
	if shadowBox {
		// 影子盒只关心被单独挑出的影子 CRS 规则与影子补丁，包级补丁不重复评估
		goto AFTER_RULE_INCLUDES
	}
	if pv := packPatchStore.Load(); pv != nil {
		if packRules, ok := pv.([]VirtualPatch); ok {
			for _, p := range packRules {
				if !p.Enabled || strings.TrimSpace(p.Rule) == "" {
					continue
				}
				sb.WriteString("\n# KWAF signed open pack patch: " + sanitizeComment(p.Name) + "\n")
				sb.WriteString(normalizeRuleForAction(p.Rule, p.Action) + "\n")
			}
		}
	}
AFTER_RULE_INCLUDES:
	if candidatePatch != nil {
		if strings.TrimSpace(candidatePatch.Rule) == "" {
			return nil, errors.New("规则内容不能为空")
		}
		sb.WriteString("\n" + candidatePatch.Rule + "\n")
	}

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(sb.String()))
	if err != nil {
		return nil, fmt.Errorf("规则编译失败: %v", err)
	}
	if candidatePatch == nil {
		loadRuleCatalog(cfg)
	}
	customCount := 0
	for _, p := range cfg.VirtualPatches {
		if p.Enabled {
			customCount++
		}
	}
	return &wafBox{
		waf:         waf,
		crsVersion:  crsVer,
		ruleFiles:   len(crsRules),
		customCount: customCount,
	}, nil
}

func sanitizeComment(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func normalizeRuleForAction(rule, action string) string {
	if action != "log" {
		return rule
	}
	re := regexp.MustCompile(`(?i)(,|\")(\s*)(deny|block|drop)(\s*,)`)
	rule = re.ReplaceAllString(rule, `${1}${2}pass${4}`)
	return rule
}

func detectCRSVersion(setupPath string) string {
	txt := readText(setupPath)
	re := regexp.MustCompile(`crs_setup_version=([0-9]{3,4})`)
	if m := re.FindStringSubmatch(txt); len(m) > 1 {
		s := m[1]
		if len(s) == 4 {
			return s[0:1] + "." + s[1:3] + "." + s[3:4]
		}
		return s[0:1] + "." + s[1:2] + "." + s[2:3]
	}
	re2 := regexp.MustCompile(`crs_setup_version['"]?\s+["']?([0-9]+\.[0-9]+\.[0-9]+)`)
	if m := re2.FindStringSubmatch(txt); len(m) > 1 {
		return m[1]
	}
	return "4.x"
}

func hostPortToIPPort(r *http.Request) (string, int, string, int) {
	host, portStr, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.Trim(r.RemoteAddr, "[]")
		portStr = "0"
	}
	port := atoiDefault(portStr, 0)
	localHost, localPort := "", 0
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if h, p, e := net.SplitHostPort(addr.String()); e == nil {
			localHost = h
			localPort = atoiDefault(p, 0)
		}
	}
	return host, port, localHost, localPort
}

type bodySkipCtxKey struct{}

func withBodyInspectionSkip(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), bodySkipCtxKey{}, true))
}

func (em *EngineManager) InspectRequest(r *http.Request, bodyLimit int64) (*InspectResult, error) {
	box := em.box.Load()
	return inspectWithBox(box, r, bodyLimit)
}

// inspectWithBox 允许对指定已编译的规则盒执行检测（用于补丁工厂的候选规则回放，不污染线上引擎）
func inspectWithBox(box *wafBox, r *http.Request, bodyLimit int64) (*InspectResult, error) {
	if box == nil || box.waf == nil {
		return nil, errors.New("规则引擎尚未就绪")
	}
	tx := box.waf.NewTransaction()
	res := &InspectResult{tx: tx}

	client, cport, server, sport := hostPortToIPPort(r)
	tx.ProcessConnection(client, cport, server, sport)
	uri := ""
	if r.URL != nil {
		uri = r.URL.RequestURI()
	}
	if uri == "" {
		uri = r.RequestURI
	}
	if r.Method == http.MethodConnect {
		uri = strings.TrimPrefix(uri, "//")
	}
	tx.ProcessURI(uri, r.Method, r.Proto)

	sawHost := false
	for k, values := range r.Header {
		if strings.EqualFold(k, "Host") {
			sawHost = true
		}
		for _, v := range values {
			tx.AddRequestHeader(k, v)
		}
	}
	if !sawHost && r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
	}
	tx.SetServerName(hostOnly(r.Host))
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}

	if in := tx.ProcessRequestHeaders(); in != nil {
		res.interrupted = in
		res.matches = collectMatches(tx, in)
		return res, nil
	}

	skipBody := false
	if v, ok := r.Context().Value(bodySkipCtxKey{}).(bool); ok {
		skipBody = v
	}
	if tx.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody && !skipBody {
		if bodyLimit <= 0 {
			bodyLimit = 1048576
		}
		buf, _, readErr := ensureBodyPrefix(r, bodyLimit)
		if readErr != nil {
			tx.Close()
			return nil, fmt.Errorf("读取请求体失败: %v", readErr)
		}
		it, _, err := tx.ReadRequestBodyFrom(bytes.NewReader(buf))
		if err != nil {
			tx.Close()
			resetBodyFromCache(r)
			return nil, fmt.Errorf("写入规则缓冲失败: %v", err)
		}
		if it != nil {
			res.interrupted = it
			res.matches = collectMatches(tx, it)
			resetBodyFromCache(r)
			return res, nil
		}
	}
	defer resetBodyFromCache(r)

	it, err := tx.ProcessRequestBody()
	if err != nil {
		tx.Close()
		return nil, fmt.Errorf("请求体检测失败: %v", err)
	}
	res.interrupted = it
	res.matches = collectMatches(tx, it)
	return res, nil
}

func collectMatches(tx types.Transaction, in *types.Interruption) []RuleMatch {
	var out []RuleMatch
	seen := map[int]bool{}
	msgByID := map[int]string{}
	ordered := tx.MatchedRules()
	validMsg := map[int]bool{}
	for _, mr := range ordered {
		id := mr.Rule().ID()
		msg := mr.Message()
		if msg == "" {
			msg = mr.Data()
		}
		msgByID[id] = msg
		raw := strings.ToLower(mr.Rule().Raw())
		if !strings.Contains(raw, "nolog") {
			validMsg[id] = true
		}
	}
	if in != nil {
		seen[in.RuleID] = true
		m := msgByID[in.RuleID]
		if m == "" {
			m = "WAF 阻断规则命中"
		}
		out = append(out, RuleMatch{RuleID: in.RuleID, Msg: m})
	}
	for _, mr := range ordered {
		id := mr.Rule().ID()
		if isNoiseRuleID(id) {
			continue
		}
		if seen[id] || !validMsg[id] {
			continue
		}
		msg := msgByID[id]
		if msg == "" {
			continue
		}
		seen[id] = true
		if len(msg) > 200 {
			msg = msg[:200]
		}
		out = append(out, RuleMatch{RuleID: id, Msg: msg})
		if len(out) >= 10 {
			break
		}
	}
	return out
}

func (b *wafBox) info() (string, int, int) {
	if b == nil {
		return "", 0, 0
	}
	return b.crsVersion, b.ruleFiles, b.customCount
}
