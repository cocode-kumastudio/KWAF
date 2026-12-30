package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 影子模式（Shadow Mode）：
// 1) 虚拟补丁级 Shadow=true：补丁编译进独立影子规则盒，不参与线上阻断；命中仅写影子统计与影子事件；
// 2) CRS 规则级 ShadowRuleIDs：从主规则盒移除，放入影子规则盒运行；
// 3) 运行满 ShadowAutoPromoteHours（默认 24h）且候选配置通过正常流量回放 + 历史误报样本 0 误报预检，自动转为正式拦截。

type shadowRuleStat struct {
	RuleID       int      `json:"rule_id"`
	Label        string   `json:"label"`
	Hits         int64    `json:"hits"`
	FirstSeen    int64    `json:"first_seen"`
	LastSeen     int64    `json:"last_seen"`
	SampleURIs   []string `json:"sample_uris"`
	IPs          []string `json:"ips"`
	AutoPromoted bool     `json:"auto_promoted,omitempty"`
}

type shadowStore struct {
	mu    sync.Mutex
	stats map[int]*shadowRuleStat
	ips   map[int]map[string]bool
	ready bool
}

var globalShadowStore = &shadowStore{
	stats: map[int]*shadowRuleStat{},
	ips:   map[int]map[string]bool{},
}

func shadowStatePath() string {
	return filepath.Join(DataDir, "shadow_stats.json")
}

func (s *shadowStore) loadLocked() {
	if s.ready {
		return
	}
	s.ready = true
	b, err := os.ReadFile(shadowStatePath())
	if err != nil {
		return
	}
	var arr []shadowRuleStat
	if json.Unmarshal(b, &arr) == nil {
		for _, st := range arr {
			cp := st
			s.stats[st.RuleID] = &cp
		}
	}
}

func (s *shadowStore) saveLocked() {
	arr := make([]shadowRuleStat, 0, len(s.stats))
	for _, st := range s.stats {
		arr = append(arr, *st)
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i].RuleID < arr[j].RuleID })
	_ = saveJSONAtomic(shadowStatePath(), arr, 0600)
}

func (s *shadowStore) record(ruleID int, label, uri, ip string, maxSampleURIs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	st, ok := s.stats[ruleID]
	if !ok {
		st = &shadowRuleStat{RuleID: ruleID, Label: label, FirstSeen: time.Now().Unix()}
		s.stats[ruleID] = st
	}
	if st.Label == "" {
		st.Label = label
	}
	st.Hits++
	st.LastSeen = time.Now().Unix()
	st.SampleURIs = appendUniqueStr(st.SampleURIs, truncateStr(maskParamsForSample(uri), 180), maxSampleURIs)
	st.IPs = appendUniqueStr(st.IPs, ip, 20)
	if s.ips[ruleID] == nil {
		s.ips[ruleID] = map[string]bool{}
	}
	s.ips[ruleID][ip] = true
}

func appendUniqueStr(arr []string, v string, maxN int) []string {
	for _, x := range arr {
		if x == v {
			return arr
		}
	}
	arr = append(arr, v)
	if maxN > 0 && len(arr) > maxN {
		return arr[len(arr)-maxN:]
	}
	return arr
}

func (s *shadowStore) snapshot(cfg *Config) map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	items := make([]map[string]interface{}, 0, len(s.stats))
	for _, st := range s.stats {
		cp := *st
		if s.ips[cp.RuleID] != nil {
			cp.SampleURIs = append([]string(nil), cp.SampleURIs...)
		}
		ageH := 0.0
		if cp.FirstSeen > 0 {
			ageH = time.Since(time.Unix(cp.FirstSeen, 0)).Hours()
		}
		items = append(items, map[string]interface{}{
			"rule_id":         cp.RuleID,
			"label":           cp.Label,
			"hits":            cp.Hits,
			"distinct_ips":    len(s.ips[cp.RuleID]),
			"first_seen":      cp.FirstSeen,
			"last_seen":       cp.LastSeen,
			"age_hours":       fmt.Sprintf("%.1f", ageH),
			"sample_uris":     cp.SampleURIs,
			"sample_ips":      cp.IPs,
			"auto_promoted":   cp.AutoPromoted,
			"promote_after_h": cfg.ShadowAutoPromoteHours,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		a, _ := items[i]["rule_id"].(int)
		b, _ := items[j]["rule_id"].(int)
		return a < b
	})
	shadowIDs := make([]int, 0)
	for _, p := range cfg.VirtualPatches {
		if p.Shadow {
			shadowIDs = append(shadowIDs, virtualPatchRuleID(p.Rule))
		}
	}
	return map[string]interface{}{
		"enabled":            cfg.ShadowEnabled,
		"shadow_rule_ids":    cfg.ShadowRuleIDs,
		"shadow_patch_ids":   shadowIDs,
		"auto_promote_hours": cfg.ShadowAutoPromoteHours,
		"items":              items,
	}
}

func (s *shadowStore) markPromoted(ruleID int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	if st, ok := s.stats[ruleID]; ok {
		st.AutoPromoted = true
		s.saveLocked()
	}
}

func (s *shadowStore) clear(ruleID int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	delete(s.stats, ruleID)
	delete(s.ips, ruleID)
	s.saveLocked()
}

var ruleIDRegex = regexp.MustCompile(`(?i)id\s*:\s*(\d+)`)

func virtualPatchRuleID(rule string) int {
	m := ruleIDRegex.FindStringSubmatch(rule)
	if len(m) < 2 {
		return 0
	}
	id, _ := strconv.Atoi(m[1])
	return id
}

func (a *App) shadowTargetIDs() map[int]bool {
	cfg := a.getConfig()
	ids := map[int]bool{}
	for _, id := range cfg.ShadowRuleIDs {
		ids[id] = true
	}
	for _, p := range cfg.VirtualPatches {
		if p.Shadow && p.Enabled {
			if rid := virtualPatchRuleID(p.Rule); rid > 0 {
				ids[rid] = true
			}
		}
	}
	return ids
}

func cfgNeedsShadowBox(cfg *Config) bool {
	if cfg.ShadowEnabled && len(cfg.ShadowRuleIDs) > 0 {
		return true
	}
	for _, p := range cfg.VirtualPatches {
		if p.Enabled && p.Shadow && strings.TrimSpace(p.Rule) != "" {
			return true
		}
	}
	return false
}

// runShadowEvaluation 在请求未被主规则盒阻断后执行影子规则盒检测，只记录不拦截。
func (a *App) runShadowEvaluation(r *http.Request, cfg *Config) {
	sbox := a.engine.shadowBox.Load()
	if sbox == nil || sbox.waf == nil {
		return
	}
	resetBodyFromCache(r)
	defer resetBodyFromCache(r)
	res, err := inspectWithBox(sbox, r, cfg.BodyLimitBytes)
	if err != nil || res == nil {
		return
	}
	defer res.Close()
	targets := a.shadowTargetIDs()
	seen := map[int]bool{}
	collect := func(id int, msg string) {
		if !targets[id] || seen[id] {
			return
		}
		seen[id] = true
		label := msg
		for _, p := range cfg.VirtualPatches {
			if p.Shadow && virtualPatchRuleID(p.Rule) == id {
				label = p.Name
				break
			}
		}
		globalShadowStore.record(id, label, r.RequestURI, a.clientIP(r), 5)
		if a.metrics != nil {
			a.metrics.shadowHits.Add(1)
		}
	}
	if res.interrupted != nil {
		rid, msg := selectPrimaryBlockRule(res.interrupted.RuleID, res.matches)
		collect(rid, msg)
	}
	for _, m := range res.matches {
		collect(m.RuleID, m.Msg)
	}
}

// promoteShadowRule 把指定 CRS 影子规则或影子虚拟补丁转为正式拦截（返回应用的规则 ID）。
func (a *App) promoteShadowRule(ruleID int, reason string) (bool, string) {
	next := cloneConfig(a.getConfig())
	found := false
	if len(next.ShadowRuleIDs) > 0 {
		kept := make([]int, 0, len(next.ShadowRuleIDs))
		for _, id := range next.ShadowRuleIDs {
			if id == ruleID {
				found = true
			} else {
				kept = append(kept, id)
			}
		}
		next.ShadowRuleIDs = kept
	}
	for i := range next.VirtualPatches {
		p := &next.VirtualPatches[i]
		if virtualPatchRuleID(p.Rule) == ruleID || int64(ruleID) == p.ID {
			if p.Shadow {
				p.Shadow = false
				if p.Action == "log" || p.Action == "" {
					p.Action = "block"
				}
				found = true
			}
		}
	}
	if !found {
		return false, "该规则不在影子列表中（可能已转正或不存在）"
	}
	if _, err := a.applyNewConfigWithRollout(next, reason); err != nil {
		return false, err.Error()
	}
	globalShadowStore.markPromoted(ruleID)
	return true, "规则已转正为正式拦截并热加载生效"
}

// tickShadowAutoPromote 每小时检查一次满窗口且回放预检 0 误报的影子规则，自动转正。
func (a *App) tickShadowAutoPromote() {
	cfg := a.getConfig()
	if !cfg.ShadowEnabled || cfg.ShadowAutoPromoteHours <= 0 {
		return
	}
	globalShadowStore.mu.Lock()
	globalShadowStore.loadLocked()
	candidates := []int{}
	cutoff := time.Duration(cfg.ShadowAutoPromoteHours) * time.Hour
	now := time.Now()
	for id, st := range globalShadowStore.stats {
		if st.AutoPromoted {
			continue
		}
		if now.Sub(time.Unix(st.FirstSeen, 0)) >= cutoff {
			candidates = append(candidates, id)
		}
	}
	globalShadowStore.mu.Unlock()

	for _, rid := range candidates {
		next := cloneConfig(cfg)
		for i := range next.VirtualPatches {
			p := &next.VirtualPatches[i]
			if virtualPatchRuleID(p.Rule) == rid {
				p.Shadow = false
			}
		}
		kept := []int{}
		for _, id := range next.ShadowRuleIDs {
			if id != rid {
				kept = append(kept, id)
			}
		}
		next.ShadowRuleIDs = kept
		box, err := a.engine.CompileOnly(next, nil)
		if err != nil {
			log.Printf("[kwafd] 影子规则 %d 自动转正预编译失败: %v", rid, err)
			continue
		}
		rep := runNormalTrafficPrecheck(a, box, cfg.Advanced.UpdatePrecheckMaxFP, false)
		a.appendFPSampleRegression(rep, box, false)
		if ok, _ := rep["passed"].(bool); !ok {
			log.Printf("[kwafd] 影子规则 %d 满观察窗口但预检存在误报，暂缓自动转正", rid)
			continue
		}
		if ok, msg := a.promoteShadowRule(rid, fmt.Sprintf("影子模式满 %d 小时且预检零误报自动转正", cfg.ShadowAutoPromoteHours)); ok {
			log.Printf("[kwafd] 影子规则 %d 已自动转正（%s）", rid, msg)
		}
	}
}
