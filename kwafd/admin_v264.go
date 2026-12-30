package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

func lookupEventByID(el *EventLog, id int64) *SecurityEvent {
	if el == nil || id <= 0 {
		return nil
	}
	el.mu.Lock()
	defer el.mu.Unlock()
	for i := 0; i < el.count; i++ {
		idx := (el.head - 1 - i + el.cap) % el.cap
		if el.ring[idx].ID == id {
			cp := el.ring[idx]
			return &cp
		}
	}
	return nil
}

var formSensitiveKey = regexp.MustCompile(`(?i)(pass|pwd|token|secret|auth|credit|card)`)

func sanitizeSampleBody(body, contentType string) string {
	if len(body) == 0 || !strings.Contains(strings.ToLower(contentType), "application/x-www-form-urlencoded") {
		return ""
	}
	if len(body) > 8192 {
		body = body[:8192]
	}
	parts := strings.Split(body, "&")
	for i, p := range parts {
		kv := strings.SplitN(p, "=", 2)
		if formSensitiveKey.MatchString(kv[0]) {
			parts[i] = kv[0] + "=***"
		}
	}
	return strings.Join(parts, "&")
}

func (a *App) handleV264Admin(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	switch {

	case path == "/api/exceptions" && r.Method == "GET":
		cfg := a.getConfig()
		_ = globalFPSamples.List()
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "items": cfg.RuleExceptions, "fp_samples_count": len(globalFPSamples.List()),
		})
		return true

	case path == "/api/exceptions/add" && r.Method == "POST":
		var req struct {
			EventID int64  `json:"event_id"`
			Scope   string `json:"scope"` // site_rule / uri_rule / uri_param / rule_only
			RuleID  int    `json:"rule_id"`
			Host    string `json:"host"`
			URI     string `json:"uri"`
			Param   string `json:"param"`
			Note    string `json:"note"`
			SaveFPS bool   `json:"save_fp_sample"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		ev := lookupEventByID(a.events, req.EventID)
		if ev != nil {
			if req.RuleID == 0 {
				req.RuleID = ev.RuleID
			}
			if req.Host == "" {
				req.Host = ev.Host
			}
			if req.URI == "" {
				req.URI = strings.SplitN(ev.URI, "?", 2)[0]
			}
			if req.Note == "" {
				req.Note = ev.RuleMsg
			}
		}
		if req.RuleID <= 0 || req.RuleID >= 1000000 {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "规则 ID 无效（需为 1-999999 的整数）"})
			return true
		}
		scope := req.Scope
		if scope == "" {
			scope = "site_rule"
		}
		ex := RuleException{
			RuleID: req.RuleID, Note: req.Note, Enabled: true,
		}
		switch scope {
		case "rule_only":
			// 全局禁用单规则（显式选择时才生效）
		case "uri_param":
			ex.Host = req.Host
			ex.URI = req.URI
			ex.Param = strings.TrimSpace(req.Param)
			if ex.URI == "" || ex.Param == "" {
				jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "按参数加白必须提供 URI 与参数名 param"})
				return true
			}
		case "uri_rule":
			ex.Host = req.Host
			ex.URI = req.URI
			if ex.URI == "" {
				jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "按路径加白必须提供 URI 路径"})
				return true
			}
		default: // site_rule
			ex.Host = req.Host
			if ex.Host == "" {
				jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "按站点加白必须提供 Host 域名"})
				return true
			}
		}
		next := cloneConfig(a.getConfig())
		next.RuleExceptions = append(next.RuleExceptions, ex)
		if err := next.Normalize(); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		// 找回 Normalize 分配 ID 的那条记录（按内容匹配最后一条）
		added := RuleException{}
		for i := len(next.RuleExceptions) - 1; i >= 0; i-- {
			cand := next.RuleExceptions[i]
			if cand.RuleID == ex.RuleID && cand.Host == strings.ToLower(strings.TrimSpace(ex.Host)) && cand.URI == strings.TrimSpace(ex.URI) && cand.Param == ex.Param {
				added = cand
				break
			}
		}
		if req.SaveFPS || req.EventID != 0 || ev != nil {
			method := "GET"
			ua := ""
			if ev != nil {
				method = ev.Method
				ua = ev.UserAgent
			}
			sampleURI := req.URI
			if ev != nil {
				sampleURI = ev.URI
			}
			globalFPSamples.Add(FPSample{
				Host: strings.ToLower(strings.TrimSpace(ex.Host)), URI: maskParamsForSample(sampleURI), Method: method,
				UserAgent: ua, RuleID: ex.RuleID, ExID: added.ID,
			})
		}
		res, err := a.applyNewConfigWithRollout(next, fmt.Sprintf("新增精准误报加白 rule=%d scope=%s", ex.RuleID, scope))
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		res["exception"] = added
		res["msg"] = fmt.Sprintf("已添加精准加白（规则 %d），仅对指定作用域生效，其余站点与其他参数继续受保护", ex.RuleID)
		jsonResponse(w, 200, res)
		return true

	case path == "/api/exceptions/delete" && r.Method == "POST":
		var req struct {
			ID     int64 `json:"id"`
			RuleID int   `json:"rule_id"` // 可选：按规则 ID 批量删除全部精准加白
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		next := cloneConfig(a.getConfig())
		kept := make([]RuleException, 0, len(next.RuleExceptions))
		removed := 0
		for _, ex := range next.RuleExceptions {
			if (req.ID > 0 && ex.ID == req.ID) || (req.ID == 0 && req.RuleID > 0 && ex.RuleID == req.RuleID) {
				removed++
				continue
			}
			kept = append(kept, ex)
		}
		if removed == 0 {
			jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "未找到匹配的精准加白规则"})
			return true
		}
		next.RuleExceptions = kept
		res, err := a.applyNewConfigWithRollout(next, "删除精准误报加白规则")
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		res["removed"] = removed
		jsonResponse(w, 200, res)
		return true

	case path == "/api/exceptions/toggle" && r.Method == "POST":
		var req struct {
			ID      int64 `json:"id"`
			Enabled bool  `json:"enabled"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		next := cloneConfig(a.getConfig())
		found := false
		for i := range next.RuleExceptions {
			if next.RuleExceptions[i].ID == req.ID {
				next.RuleExceptions[i].Enabled = req.Enabled
				found = true
			}
		}
		if !found {
			jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "未找到该加白条目"})
			return true
		}
		res, err := a.applyNewConfigWithRollout(next, "切换精准误报加白状态")
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		jsonResponse(w, 200, res)
		return true

	case path == "/api/fp_samples" && r.Method == "GET":
		list := globalFPSamples.List()
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "items": list, "count": len(list)})
		return true

	case path == "/api/fp_samples/clear" && r.Method == "POST":
		globalFPSamples.Clear()
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "历史误报样本库已清空"})
		return true

	case path == "/api/shadow/status" && r.Method == "GET":
		out := globalShadowStore.snapshot(a.getConfig())
		out["ok"] = true
		out["shadow_engine_ready"] = a.engine.shadowBox.Load() != nil
		jsonResponse(w, 200, out)
		return true

	case path == "/api/shadow/promote" && r.Method == "POST":
		var req struct {
			RuleID int `json:"rule_id"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		ok, msg := a.promoteShadowRule(req.RuleID, fmt.Sprintf("管理员手动转正影子规则 %d", req.RuleID))
		if !ok {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": msg})
			return true
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": msg})
		return true

	case path == "/api/shadow/reset" && r.Method == "POST":
		var req struct {
			RuleID int `json:"rule_id"`
		}
		_ = readBodyJSON(r, &req)
		if req.RuleID > 0 {
			globalShadowStore.clear(req.RuleID)
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "影子统计已清理"})
		return true

	case path == "/api/metrics/latency" && r.Method == "GET":
		hours := atoiDefault(r.URL.Query().Get("hours"), 24)
		out := a.getMetrics().seriesReport(hours)
		out["active_bans"] = len(a.bans.List())
		out["mirror"] = map[string]interface{}{
			"enabled": a.getConfig().MirrorEnabled,
			"listen":  a.getConfig().MirrorListen,
		}
		jsonResponse(w, 200, out)
		return true

	case path == "/api/metrics/prometheus" && r.Method == "GET":
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(a.getMetrics().prometheusText(len(a.bans.List()))))
		return true

	case path == "/api/mirror/report" && r.Method == "GET":
		jsonResponse(w, 200, a.mirrorReport())
		return true

	case path == "/api/mirror/reset" && r.Method == "POST":
		globalMirror.resetStats()
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "Mirror 观察统计已清零重新开始评估"})
		return true

	case path == "/api/techstack" && r.Method == "GET":
		jsonResponse(w, 200, globalTechStacks.summary(a.getConfig()))
		return true

	case path == "/api/site/tuning" && r.Method == "POST":
		var req struct {
			Name               string `json:"name"`
			UpstreamTimeoutSec int    `json:"upstream_timeout_sec"`
			TechStack          string `json:"tech_stack"`
			TechStackPrune     bool   `json:"tech_stack_prune"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		next := cloneConfig(a.getConfig())
		sc, ok := next.Sites[req.Name]
		if !ok {
			jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "未找到站点 " + req.Name})
			return true
		}
		sc.UpstreamTimeoutSec = req.UpstreamTimeoutSec
		sc.TechStack = strings.ToLower(strings.TrimSpace(req.TechStack))
		sc.TechStackPrune = req.TechStackPrune
		if sc.UpstreamTimeoutSec > 0 && (sc.UpstreamTimeoutSec < 10 || sc.UpstreamTimeoutSec > 3600) {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "站点超时秒数需在 10-3600 之间（或填 0 使用全局默认）"})
			return true
		}
		res, err := a.applyNewConfigWithRollout(next, "更新站点级超时与技术栈裁剪配置")
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return true
		}
		jsonResponse(w, 200, res)
		return true
	}
	return false
}
