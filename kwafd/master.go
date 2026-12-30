package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// 多机主控（Master -> Nodes）：
// 复用 cluster.go 已有的 HMAC-SHA256 签名通道（X-KWAF-TS / X-KWAF-SIG），新增：
// - /fed/policy   ：节点接收主控下发的黑白名单、封禁/解封、精准加白与虚拟补丁
// - /fed/overview ：节点上报健康度、拦截统计、延迟分位数与活跃封禁数
// - /api/cluster/overview    ：主控并发聚合全部节点状态与跨机 Top 排行
// - /api/cluster/push_policy ：主控一键批量下发策略到指定或全部启用节点

type fedPolicyPayload struct {
	Type           string           `json:"type"`
	Whitelist      []string         `json:"whitelist,omitempty"`
	BlockCIDRs     []string         `json:"block_cidrs,omitempty"`
	BlockURIs      []string         `json:"block_uris,omitempty"`
	BlockUAs       []string         `json:"block_uas,omitempty"`
	AddBans        []clusterBanItem `json:"add_bans,omitempty"`
	RemoveBans     []string         `json:"remove_bans,omitempty"`
	Exceptions     []RuleException  `json:"rule_exceptions,omitempty"`
	PushWhitelist  bool             `json:"push_whitelist"`
	PushBlacklist  bool             `json:"push_blacklist"`
	PushPatches    bool             `json:"push_patches"`
	PushExceptions bool             `json:"push_exceptions"`
	VirtualPatches []VirtualPatch   `json:"virtual_patches,omitempty"`
}

type fedOverviewReply struct {
	OK           bool                   `json:"ok"`
	Version      string                 `json:"version"`
	NodeName     string                 `json:"node_name"`
	Stats        map[string]interface{} `json:"stats"`
	ActiveBans   int                    `json:"active_bans"`
	EngineOK     bool                   `json:"engine_ok"`
	ManualBypass bool                   `json:"manual_bypass"`
	Latency      map[string]interface{} `json:"latency"`
	Protected    int                    `json:"protected_cnt"`
}

func (cm *ClusterManager) handleFedPolicy(w http.ResponseWriter, r *http.Request) {
	a := cm.ownerApp()
	if a == nil {
		jsonResponse(w, 500, map[string]interface{}{"ok": false, "error": "app unavailable"})
		return
	}
	body, code, msg := cm.readAuthedBody(r, true)
	if code != 200 {
		jsonResponse(w, code, map[string]interface{}{"ok": false, "error": msg})
		return
	}
	var p fedPolicyPayload
	if err := json.Unmarshal(body, &p); err != nil {
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "JSON 解析失败"})
		return
	}
	next := cloneConfig(a.getConfig())
	if p.PushWhitelist && p.Whitelist != nil {
		next.Whitelist = p.Whitelist
	}
	if p.PushBlacklist {
		if p.BlockCIDRs != nil {
			next.BlockCIDRs = p.BlockCIDRs
		}
		if p.BlockURIs != nil {
			next.BlockURIs = p.BlockURIs
		}
		if p.BlockUAs != nil {
			next.BlockUAs = p.BlockUAs
		}
	}
	if p.PushPatches && p.VirtualPatches != nil {
		next.VirtualPatches = p.VirtualPatches
	}
	if p.PushExceptions && p.Exceptions != nil {
		// 合并去重：本地已有的 (Host, URI, Param, RuleID) 不重复追加
		exist := map[string]bool{}
		for _, ex := range next.RuleExceptions {
			exist[exceptionDedupKey(ex)] = true
		}
		for _, ex := range p.Exceptions {
			ex.ID = 0
			k := exceptionDedupKey(ex)
			if !exist[k] && len(next.RuleExceptions) < 180 {
				next.RuleExceptions = append(next.RuleExceptions, ex)
				exist[k] = true
			}
		}
	}
	res := map[string]interface{}{"ok": true}
	if (p.PushExceptions && len(p.Exceptions) > 0) || (p.PushWhitelist && p.Whitelist != nil) || p.PushBlacklist || (p.PushPatches && p.VirtualPatches != nil) {
		applied, err := a.applyNewConfigWithRollout(next, "主控下发策略同步")
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res["config"] = applied
	}
	banAdded := 0
	for _, b := range p.AddBans {
		dur := int(b.ExpiresAt - nowUnix())
		if b.ExpiresAt == 0 {
			dur = 3600
		}
		if dur <= 0 {
			continue
		}
		if a.bans.Add(b.IP, dur, b.Reason, "master") != nil {
			banAdded++
		}
	}
	for _, ip := range p.RemoveBans {
		a.bans.Remove(ip)
	}
	res["bans_added"] = banAdded
	jsonResponse(w, 200, res)
}

func exceptionDedupKey(ex RuleException) string {
	return ex.Host + "|" + ex.URI + "|" + ex.Param + "|" + itoaSmall(ex.RuleID)
}

func (cm *ClusterManager) handleFedOverview(w http.ResponseWriter, r *http.Request) {
	a := cm.ownerApp()
	if a == nil {
		jsonResponse(w, 500, map[string]interface{}{"ok": false})
		return
	}
	_, code, msg := cm.readAuthedBody(r, false)
	if code != 200 {
		jsonResponse(w, code, map[string]interface{}{"ok": false, "error": msg})
		return
	}
	cfg := a.getConfig()
	ok, _ := a.engine.LastStatus()
	protected := 0
	for _, s := range cfg.Sites {
		if s.Mode != "off" {
			protected++
		}
	}
	nodeName := cfg.Advanced.ClusterNodeName
	if nodeName == "" {
		nodeName = cfg.ServerLabel
	}
	lat := map[string]interface{}{}
	lat = a.getMetrics().latencySummary()
	jsonResponse(w, 200, map[string]interface{}{
		"ok":            true,
		"version":       KWAFDVersion,
		"node_name":     nodeName,
		"stats":         a.events.Snapshot(),
		"active_bans":   len(a.bans.List()),
		"engine_ok":     ok,
		"manual_bypass": cfg.ManualBypass,
		"protected_cnt": protected,
		"latency":       lat,
	})
}

func (a *App) handleMasterAdmin(w http.ResponseWriter, r *http.Request) bool {
	cm := a.getAdv().cluster
	switch {
	case r.URL.Path == "/api/cluster/overview" && r.Method == "GET":
		cfg := a.getConfig()
		lat := a.getMetrics().latencySummary()
		nodes := []map[string]interface{}{
			{
				"local": true, "url": "local", "name": "本机主控", "ok": true,
				"version": KWAFDVersion, "stats": a.events.Snapshot(),
				"active_bans": len(a.bans.List()), "latency": lat,
				"engine_ok": func() bool { ok, _ := a.engine.LastStatus(); return ok }(), "manual_bypass": cfg.ManualBypass,
			},
		}
		type peerRes struct {
			idx int
			m   map[string]interface{}
		}
		enabled := []struct {
			idx  int
			peer ClusterPeer
		}{}
		for i, p := range cfg.Advanced.ClusterPeers {
			if p.Enable {
				enabled = append(enabled, struct {
					idx  int
					peer ClusterPeer
				}{i, p})
			}
		}
		results := make([]map[string]interface{}, len(enabled))
		var wg sync.WaitGroup
		for k, ep := range enabled {
			wg.Add(1)
			go func(k int, peer ClusterPeer) {
				defer wg.Done()
				entry := map[string]interface{}{
					"local": false, "url": peer.URL, "name": peer.Name,
				}
				out, err := a.callClusterPeer(peer.URL, peer.Token, "GET", "/fed/overview", nil)
				if err != nil {
					entry["ok"] = false
					entry["error"] = err.Error()
				} else {
					for kk, vv := range out {
						entry[kk] = vv
					}
					entry["ok"] = true
					entry["url"] = peer.URL
					if entry["name"] == nil || entry["name"] == "" {
						entry["name"] = peer.Name
					}
				}
				results[k] = entry
			}(k, ep.peer)
		}
		wg.Wait()
		nodes = append(nodes, results...)
		// 聚合跨机统计
		agg := map[string]int64{"total": 0, "blocked": 0, "rate_429": 0, "allowed": 0, "observed": 0}
		var activeBansTotal int64
		topIPs := map[string]int64{}
		for _, nd := range nodes {
			if ok, _ := nd["ok"].(bool); !ok {
				continue
			}
			if st, ok := nd["stats"].(map[string]interface{}); ok {
				agg["total"] += toInt64(st["total_req"])
				for _, key := range []string{"blocked", "rate_429", "allowed", "observed"} {
					agg[key] += toInt64(st[key])
				}
				switch tv := st["top_ips"].(type) {
				case map[string]interface{}:
					for ip, v := range tv {
						topIPs[ip] += toInt64(v)
					}
				case []interface{}:
					for _, item := range tv {
						if m, ok := item.(map[string]interface{}); ok {
							ip := strings.TrimSpace(fmt.Sprint(m["key"]))
							if ip != "" {
								topIPs[ip] += toInt64(m["count"])
							}
						}
					}
				}
			}
			activeBansTotal += toInt64(nd["active_bans"])
		}
		type ipCnt struct {
			IP    string `json:"ip"`
			Count int64  `json:"count"`
		}
		topIPList := make([]ipCnt, 0, len(topIPs))
		for ip, c := range topIPs {
			topIPList = append(topIPList, ipCnt{IP: ip, Count: c})
		}
		sort.Slice(topIPList, func(i, j int) bool { return topIPList[i].Count > topIPList[j].Count })
		if len(topIPList) > 15 {
			topIPList = topIPList[:15]
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "nodes": nodes, "node_total": len(nodes),
			"node_online": countOnlineNodes(nodes), "aggregate": agg,
			"active_bans_total": activeBansTotal, "top_ips": topIPList,
		})
		return true

	case r.URL.Path == "/api/cluster/push_policy" && r.Method == "POST":
		var req struct {
			PeerURLs       []string `json:"peer_urls"` // 为空表示全部启用节点
			PushWhitelist  bool     `json:"push_whitelist"`
			PushBlacklist  bool     `json:"push_blacklist"`
			PushPatches    bool     `json:"push_patches"`
			PushExceptions bool     `json:"push_exceptions"`
			BanDefaultSec  int      `json:"ban_sec"`
		}
		_ = readBodyJSON(r, &req)
		if req.BanDefaultSec <= 0 {
			req.BanDefaultSec = 3600
		}
		cfg := a.getConfig()
		payload := fedPolicyPayload{
			Type:           "policy",
			PushWhitelist:  req.PushWhitelist,
			PushBlacklist:  req.PushBlacklist,
			PushPatches:    req.PushPatches,
			PushExceptions: req.PushExceptions,
		}
		if req.PushWhitelist {
			payload.Whitelist = cfg.Whitelist
		}
		if req.PushBlacklist {
			payload.BlockCIDRs = cfg.BlockCIDRs
			payload.BlockURIs = cfg.BlockURIs
			payload.BlockUAs = cfg.BlockUAs
		}
		if req.PushPatches {
			payload.VirtualPatches = cfg.VirtualPatches
		}
		if req.PushExceptions {
			payload.Exceptions = cfg.RuleExceptions
		}
		// 顺带同步当前未过期的临时封禁 IP
		for _, b := range a.bans.List() {
			payload.AddBans = append(payload.AddBans, clusterBanItem{IP: b.IP, ExpiresAt: b.ExpiresAt, Reason: b.Reason})
		}
		targets := []struct {
			URL   string
			Token string
		}{}
		for _, p := range cfg.Advanced.ClusterPeers {
			if !p.Enable {
				continue
			}
			if len(req.PeerURLs) > 0 && !containsStr(req.PeerURLs, p.URL) {
				continue
			}
			targets = append(targets, struct {
				URL   string
				Token string
			}{p.URL, p.Token})
		}
		if len(targets) == 0 {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "没有匹配的启用集群节点（请先在集群设置中添加并启用节点）"})
			return true
		}
		results := make([]map[string]interface{}, len(targets))
		var wg sync.WaitGroup
		for i, t := range targets {
			wg.Add(1)
			go func(i int, url, token string) {
				defer wg.Done()
				out, err := a.callClusterPeer(url, token, "POST", "/fed/policy", payload)
				if err != nil {
					results[i] = map[string]interface{}{"url": url, "ok": false, "error": err.Error()}
				} else {
					out["url"] = url
					results[i] = out
				}
			}(i, t.URL, t.Token)
		}
		wg.Wait()
		_ = cm
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "results": results})
		return true
	}
	return false
}

func containsStr(arr []string, v string) bool {
	for _, x := range arr {
		if x == v {
			return true
		}
	}
	return false
}

func toInt64(v interface{}) int64 {
	switch t := v.(type) {
	case int:
		return int64(t)
	case int64:
		return t
	case uint64:
		return int64(t)
	case float64:
		return int64(t)
	case float32:
		return int64(t)
	default:
		return 0
	}
}

func countOnlineNodes(nodes []map[string]interface{}) int {
	n := 0
	for _, nd := range nodes {
		if ok, _ := nd["ok"].(bool); ok {
			n++
		}
	}
	return n
}
