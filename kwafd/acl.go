package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
)

func normalizeStringList(in []string, maxItems, maxLen int) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		if len(s) > maxLen {
			s = s[:maxLen]
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxItems {
			break
		}
	}
	return out, nil
}

func isTokenMethod(m string) bool {
	if len(m) < 3 || len(m) > 10 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}

func matchSubstrFold(s string, subs []string) string {
	ls := strings.ToLower(s)
	for _, sub := range subs {
		sub = strings.ToLower(strings.TrimSpace(sub))
		if sub != "" && strings.Contains(ls, sub) {
			return sub
		}
	}
	return ""
}

func matchMethodUpper(method string, list []string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	for _, item := range list {
		if strings.ToUpper(strings.TrimSpace(item)) == m && m != "" {
			return m
		}
	}
	return ""
}

func matchAllowPath(path string, list []string) string {
	lp := strings.ToLower(path)
	for _, raw := range list {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			if prefix != "" && strings.HasPrefix(lp, prefix) {
				return raw
			}
			continue
		}
		if lp == p || (strings.HasPrefix(lp, p) && (strings.HasSuffix(p, "/") || len(lp) == len(p) || lp[len(p)] == '/' || lp[len(p)] == '?')) {
			return raw
		}
	}
	return ""
}

func (a *App) isBlocklistedIP(ipStr string) bool {
	a.prefixMu.RLock()
	bp := a.blockPrefixes
	a.prefixMu.RUnlock()
	return ipAllowedByPrefixes(ipStr, bp)
}

func (a *App) handleBatchBanAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IPs     interface{} `json:"ips"`
		Seconds int         `json:"seconds"`
		Reason  string      `json:"reason"`
	}
	if err := readBodyJSON(r, &req); err != nil {
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	ips := normalizeIPsInput(req.IPs)
	dur := req.Seconds
	if dur == 0 {
		dur = a.getConfig().BanDefaultSec
	}
	if dur < 0 {
		dur = 0
	}
	if dur > 86400*365 {
		dur = 86400 * 365
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "批量封禁"
	}
	if len(reason) > 120 {
		reason = reason[:120]
	}
	added, skipped := 0, 0
	for _, ip := range ips {
		if net.ParseIP(ip) == nil || a.isWhitelisted(ip) {
			skipped++
			continue
		}
		a.addBan(ip, dur, reason, "manual")
		added++
	}
	msg := "批量封禁完成：新增/刷新 " + itoaSimple(added) + " 个"
	if skipped > 0 {
		msg += "，跳过无效或白名单 " + itoaSimple(skipped) + " 个"
	}
	jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": msg, "added": added, "skipped": skipped})
}

func normalizeIPsInput(v interface{}) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(s string) {
		for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
		}) {
			tok = strings.TrimSpace(tok)
			if tok != "" && !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
		}
	}
	switch x := v.(type) {
	case string:
		add(x)
	case []interface{}:
		for _, item := range x {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	}
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	buf := [16]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func (a *App) handleBatchUnban(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IPs interface{} `json:"ips"`
	}
	if err := readBodyJSON(r, &req); err != nil {
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	ips := normalizeIPsInput(req.IPs)
	removed := 0
	for _, ip := range ips {
		if a.bans.Remove(ip) {
			removed++
		}
	}
	jsonResponse(w, 200, map[string]interface{}{"ok": true, "removed": removed, "msg": "已解封 " + itoaSimple(removed) + " 个 IP"})
}

func (a *App) handleClearBans(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	_ = readBodyJSON(r, &req)
	if req.Mode != "all" {
		req.Mode = "auto"
	}
	n := a.bans.RemoveByType(req.Mode)
	msg := "已清理全部自动临时封禁（保留手动封禁），共 " + itoaSimple(n) + " 个"
	if req.Mode == "all" {
		msg = "已清空全部封禁记录，共 " + itoaSimple(n) + " 个"
	}
	jsonResponse(w, 200, map[string]interface{}{"ok": true, "removed": n, "msg": msg})
}

type simRuleMatch struct {
	RuleID int    `json:"rule_id"`
	Msg    string `json:"msg"`
	CN     string `json:"cn"`
}

func (a *App) handleSimulate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string `json:"method"`
		URI    string `json:"uri"`
		Host   string `json:"host"`
		UA     string `json:"ua"`
		Body   string `json:"body"`
		IP     string `json:"ip"`
	}
	if err := readBodyJSON(r, &req); err != nil {
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" || !isTokenMethod(method) {
		method = "GET"
	}
	uri := strings.TrimSpace(req.URI)
	if uri == "" {
		uri = "/"
	}
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = "simulator.local"
	}
	ip := strings.TrimSpace(req.IP)
	if net.ParseIP(ip) == nil {
		ip = "198.51.100.77"
	}
	cfg := a.getConfig()

	steps := []map[string]interface{}{}
	blockedByACL := false
	aclReason := ""

	whitelistExempt := a.isWhitelisted(ip)
	steps = append(steps, map[string]interface{}{"name": "白名单豁免", "hit": whitelistExempt, "detail": map[bool]string{true: "来源 IP 在白名单中，将跳过全部检测直接放行", false: "来源 IP 不在白名单中"}[whitelistExempt]})
	if whitelistExempt {
	}
	if !a.isWhitelisted(ip) {
		if a.isBlocklistedIP(ip) {
			blockedByACL = true
			aclReason = "来源 IP 命中 IP/CIDR 黑名单"
			steps = append(steps, map[string]interface{}{"name": "IP/CIDR 黑名单", "hit": true, "detail": aclReason})
		} else {
			steps = append(steps, map[string]interface{}{"name": "IP/CIDR 黑名单", "hit": false, "detail": "未命中"})
		}
		if !blockedByACL && matchMethodUpper(method, cfg.BlockMethods) != "" {
			blockedByACL = true
			aclReason = "HTTP 方法 " + method + " 被管控策略禁用"
			steps = append(steps, map[string]interface{}{"name": "HTTP 方法管控", "hit": true, "detail": aclReason})
		}
		if !blockedByACL {
			if uaHit := matchSubstrFold(req.UA, cfg.BlockUAs); uaHit != "" {
				blockedByACL = true
				aclReason = "User-Agent 命中自定义 UA 黑名单: " + uaHit
				steps = append(steps, map[string]interface{}{"name": "自定义 UA 黑名单", "hit": true, "detail": aclReason})
			} else {
				steps = append(steps, map[string]interface{}{"name": "自定义 UA 黑名单", "hit": false, "detail": "未命中"})
			}
		}
		if !blockedByACL {
			if uriHit := matchSubstrFold(uri, cfg.BlockURIs); uriHit != "" {
				blockedByACL = true
				aclReason = "URI 命中自定义 URL 拦截关键字: " + uriHit
				steps = append(steps, map[string]interface{}{"name": "URL 黑名单关键字", "hit": true, "detail": aclReason})
			} else {
				steps = append(steps, map[string]interface{}{"name": "URL 黑名单关键字", "hit": false, "detail": "未命中"})
			}
		}
		if !blockedByACL && cfg.ScannerBlock {
			if scHit := matchSubstrFold(req.UA, scannerUAs); scHit != "" {
				blockedByACL = true
				aclReason = "User-Agent 命中扫描器特征: " + scHit
				steps = append(steps, map[string]interface{}{"name": "扫描器 UA 特征", "hit": true, "detail": aclReason})
			} else {
				steps = append(steps, map[string]interface{}{"name": "扫描器 UA 特征", "hit": false, "detail": "未命中"})
			}
		}
	}

	engineSkipped := false
	allowHit := ""
	if !blockedByACL {
		allowHit = matchAllowPath(uriPathOnly(uri), cfg.AllowURIs)
		if allowHit != "" {
			engineSkipped = true
			steps = append(steps, map[string]interface{}{"name": "URL 白名单放行", "hit": true, "detail": "命中放行前缀 " + allowHit + "，跳过 Web 规则引擎"})
		} else {
			steps = append(steps, map[string]interface{}{"name": "URL 白名单放行", "hit": false, "detail": "未命中"})
		}
	}

	matches := []simRuleMatch{}
	interrupted := false
	if !engineSkipped {
		hreq, reqErr := safeNewSimRequest(method, uri, req.Body)
		if reqErr != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "演练请求构造失败：" + reqErr.Error()})
			return
		}
		hreq.Host = host
		hreq.RequestURI = uri
		hreq.RemoteAddr = ip + ":54321"
		hreq.Header.Set("User-Agent", req.UA)
		if req.Body != "" {
			hreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := a.engine.InspectRequest(hreq, cfg.BodyLimitBytes)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "规则引擎检测失败: " + err.Error()})
			return
		}
		interrupted = res.interrupted != nil
		for _, m := range res.matches {
			matches = append(matches, simRuleMatch{RuleID: m.RuleID, Msg: m.Msg, CN: localizeRuleMsg(m.RuleID, m.Msg)})
		}
		res.Close()
		detail := "未命中阻断规则"
		if interrupted {
			detail = "触发 Coraza 阻断中断（interruption）"
		} else if len(matches) > 0 {
			detail = "有告警/记录级规则命中，但未触发阻断动作"
		}
		steps = append(steps, map[string]interface{}{"name": "OWASP CRS / 虚拟补丁引擎", "hit": interrupted || len(matches) > 0, "blocked": interrupted, "detail": detail})
	}

	wouldBlock := !whitelistExempt && (blockedByACL || interrupted)
	verdict := "pass"
	if wouldBlock {
		verdict = "block"
	}
	summary := "按拦截模式评估：请求将被放行"
	if whitelistExempt {
		summary = "来源 IP 在白名单中，请求将被直接放行（引擎命中结果仅供参考）"
	} else if blockedByACL {
		summary = "按拦截模式评估：请求将被 ACL 策略拦截（403）— " + aclReason
	} else if interrupted {
		summary = "按拦截模式评估：请求将被 WAF 规则引擎拦截（HTTP " + itoaSimple(cfg.WebBlockStatus) + "）"
	} else if len(matches) > 0 {
		summary = "按拦截模式评估：命中告警/记录级规则，不阻断但会记录日志"
	}

	jsonResponse(w, 200, map[string]interface{}{
		"ok":         true,
		"blocked":    wouldBlock,
		"verdict":    verdict,
		"summary":    summary,
		"acl_hit":    blockedByACL,
		"acl_reason": aclReason,
		"allow_uri":  allowHit,
		"matches":    matches,
		"steps":      steps,
	})
}

func uriPathOnly(rawURI string) string {
	if i := strings.IndexByte(rawURI, '?'); i >= 0 {
		return rawURI[:i]
	}
	return rawURI
}

func safeNewSimRequest(method, rawURI, body string) (hreq *http.Request, err error) {
	defer func() {
		if r := recover(); r != nil {
			hreq = nil
			err = fmt.Errorf("URI 含非法字符（%v），已自动转义后仍无法解析", r)
		}
	}()
	esc := strings.NewReplacer(" ", "%20", "\t", "%09", "\r", "%0D", "\n", "%0A").Replace(rawURI)
	hreq = httptest.NewRequest(method, esc, strings.NewReader(body))
	return hreq, nil
}
