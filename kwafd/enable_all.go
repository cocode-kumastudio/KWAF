package main

import (
	"fmt"
	"net/http"
	"strings"
)

// SkippedSite 记录批量开启中未能接入的单个站点及原因（不影响其他站点）。
type SkippedSite struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// buildEnableAllConfig 在内存中构造批量开启后的配置（纯函数，便于沙箱单测）。
// 不修改传入的 base，也不触碰磁盘或 Nginx；站点同步通过注入的 syncFn 完成。
func buildEnableAllConfig(base *Config, names []string, mode string, syncFn func(string) (*SiteConfig, error)) (*Config, []string, []SkippedSite, error) {
	if mode != "block" && mode != "observe" {
		mode = "block"
	}
	next := cloneConfig(base)
	if next.Sites == nil {
		next.Sites = map[string]*SiteConfig{}
	}
	if len(names) > 5000 {
		names = names[:5000]
	}
	seen := map[string]bool{}
	enabled := []string{}
	skipped := []SkippedSite{}

	for _, rawName := range names {
		name := strings.TrimSpace(rawName)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		sc, err := syncFn(name)
		if err != nil || sc == nil {
			reason := "站点配置同步失败"
			if err != nil {
				reason = err.Error()
			}
			// 若已有历史接入记录，即使当前 vhost 读取失败也不丢弃记录
			if existing, ok := next.Sites[name]; ok && existing != nil {
				copied := *existing
				copied.Mode = mode
				next.Sites[name] = &copied
				enabled = append(enabled, name)
				continue
			}
			skipped = append(skipped, SkippedSite{Name: name, Reason: reason})
			continue
		}
		sc.Name = name
		sc.Mode = mode
		if existing, ok := next.Sites[name]; ok && existing != nil {
			if sc.UpstreamHTTP == "" {
				sc.UpstreamHTTP = existing.UpstreamHTTP
			}
			if sc.UpstreamHTTPS == "" {
				sc.UpstreamHTTPS = existing.UpstreamHTTPS
			}
		}
		next.Sites[name] = sc
		enabled = append(enabled, name)
	}

	if len(enabled) == 0 {
		return nil, nil, skipped, fmt.Errorf("没有可成功接入 KWAF 的站点（请确认站点已在宝塔创建、使用 Nginx 且配置了域名）")
	}
	next.ProxyEnabled = true
	if findNginxBinary() != "" {
		next.NginxManaged = true
	}
	return next, enabled, skipped, nil
}

func (a *App) handleEnableAllSites(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode  string   `json:"mode"`
		Names []string `json:"names"`
	}
	if err := readBodyJSON(r, &req); err != nil {
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	mode := req.Mode
	if mode != "block" && mode != "observe" {
		mode = "block"
	}
	next, enabled, skipped, err := buildEnableAllConfig(a.getConfig(), req.Names, mode, SyncSiteFromVhost)
	if err != nil {
		jsonResponse(w, 200, map[string]interface{}{
			"ok":      false,
			"error":   err.Error(),
			"skipped": skipped,
		})
		return
	}
	res, err := a.applyNewConfig(next)
	if err != nil {
		// applyNewConfig 出错时内含冲突阻断原因（如 btwaf 钩子活动、端口被占用）
		res = map[string]interface{}{
			"ok":      false,
			"error":   err.Error(),
			"skipped": skipped,
		}
		jsonResponse(w, 200, res)
		return
	}
	msg := fmt.Sprintf("已为 %d 个站点开启%s防护，并接管公网 80/443 端口", len(enabled), modeText(mode))
	if len(skipped) > 0 {
		msg += fmt.Sprintf("；另有 %d 个站点未能接入（可在站点列表查看或单独处理）", len(skipped))
	}
	res["ok"] = true
	res["enabled_count"] = len(enabled)
	res["enabled_sites"] = enabled
	res["skipped"] = skipped
	res["msg"] = msg
	jsonResponse(w, 200, res)
}
