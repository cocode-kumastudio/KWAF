package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 站点技术栈指纹识别与无关规则裁剪：
// 通过 X-Powered-By / Server / Set-Cookie / URL 后缀自动识别后端语言，
// 对开启 TechStackPrune 的站点用 ctl:ruleRemoveByTag 移除明确属于其他语言的规则标签（保留 *-multi 通用规则）。

var stackRemoveTags = map[string][]string{
	"php": {
		"language-java", "language-aspnet", "language-ruby", "language-powershell",
		"platform-tomcat", "platform-iis",
	},
	"java": {
		"language-php", "language-aspnet", "language-ruby", "language-powershell",
		"platform-iis", "platform-nodejs",
	},
	"python": {
		"language-php", "language-java", "language-aspnet", "language-ruby",
		"platform-tomcat", "platform-iis", "platform-nodejs",
	},
	"nodejs": {
		"language-php", "language-java", "language-aspnet", "language-ruby",
		"platform-tomcat", "platform-iis",
	},
	"dotnet": {
		"language-php", "language-java", "language-ruby", "language-powershell",
		"platform-tomcat", "platform-nodejs",
	},
}

type techStackInfo struct {
	Stack      string         `json:"stack"`
	Confidence float64        `json:"confidence"`
	Scores     map[string]int `json:"scores"`
	Signals    []string       `json:"signals"`
	UpdatedAt  int64          `json:"updated_at"`
}

type techStackStore struct {
	mu          sync.Mutex
	items       map[string]*techStackInfo
	loaded      bool
	lastPruneFP string
}

var globalTechStacks = &techStackStore{items: map[string]*techStackInfo{}}

func (s *techStackStore) path() string {
	return filepath.Join(DataDir, "tech_stacks.json")
}

func (s *techStackStore) loadLocked() {
	if s.loaded {
		return
	}
	s.loaded = true
	if b, err := os.ReadFile(s.path()); err == nil {
		_ = json.Unmarshal(b, &s.items)
	}
	if s.items == nil {
		s.items = map[string]*techStackInfo{}
	}
}

func (s *techStackStore) bump(host string, stack string, weight int, signal string) {
	if stack == "" {
		return
	}
	host = strings.ToLower(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	info := s.items[host]
	if info == nil {
		info = &techStackInfo{Stack: "unknown", Scores: map[string]int{}}
		s.items[host] = info
	}
	info.Scores[stack] += weight
	info.UpdatedAt = time.Now().Unix()
	info.Signals = appendUniqueStr(info.Signals, signal, 10)
	// 取最高分
	best := "unknown"
	bestScore := 0
	second := 0
	for k, v := range info.Scores {
		if v > bestScore {
			second = bestScore
			bestScore = v
			best = k
		} else if v > second {
			second = v
		}
	}
	info.Stack = best
	if bestScore > 0 {
		info.Confidence = float64(bestScore-second) / float64(bestScore+second)
	}
	if info.Confidence > 1 {
		info.Confidence = 1
	}
	// 持久化节流：仅在分数显著变化时写（避免每请求 IO）
	if len(info.Signals)%5 == 1 {
		_ = saveJSONAtomic(s.path(), s.items, 0600)
	}
}

func (s *techStackStore) observeRequest(host string, r *http.Request) {
	ck := strings.ToLower(r.Header.Get("Cookie"))
	if strings.Contains(ck, "phpsessid") {
		s.bump(host, "php", 5, "cookie:PHPSESSID")
	} else if strings.Contains(ck, "jsessionid") {
		s.bump(host, "java", 5, "cookie:JSESSIONID")
	} else if strings.Contains(ck, "asp.net_sessionid") {
		s.bump(host, "dotnet", 5, "cookie:ASP.NET_SessionId")
	}
	p := strings.ToLower(r.URL.Path)
	switch {
	case strings.HasSuffix(p, ".php"):
		s.bump(host, "php", 2, "ext:.php")
	case strings.HasSuffix(p, ".jsp") || strings.HasSuffix(p, ".do") || strings.HasSuffix(p, ".action"):
		s.bump(host, "java", 2, "ext:java")
	case strings.HasSuffix(p, ".aspx") || strings.HasSuffix(p, ".ashx"):
		s.bump(host, "dotnet", 2, "ext:.aspx")
	}
}

func (s *techStackStore) observeResponse(host string, h http.Header) {
	xpb := strings.ToLower(h.Get("X-Powered-By"))
	srv := strings.ToLower(h.Get("Server"))
	switch {
	case strings.Contains(xpb, "php"):
		s.bump(host, "php", 10, "X-Powered-By:PHP")
	case strings.Contains(xpb, "asp.net") || strings.Contains(srv, "asp.net"):
		s.bump(host, "dotnet", 10, "X-Powered-By:ASP.NET")
	case strings.Contains(xpb, "express") || strings.Contains(xpb, "node"):
		s.bump(host, "nodejs", 8, "X-Powered-By:Express")
	case strings.Contains(xpb, "tornado") || strings.Contains(xpb, "flask") || strings.Contains(xpb, "gunicorn") || strings.Contains(srv, "gunicorn") || strings.Contains(srv, "uvicorn"):
		s.bump(host, "python", 8, "Server:python-framework")
	case strings.Contains(xpb, "jsp") || strings.Contains(xpb, "servlet"):
		s.bump(host, "java", 8, "X-Powered-By:Servlet")
	}
}

func (s *techStackStore) get(host string) string {
	host = strings.ToLower(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	if info, ok := s.items[host]; ok && info.Confidence >= 0.3 {
		return info.Stack
	}
	return ""
}

func effectiveSiteStack(global *techStackStore, site *SiteConfig) string {
	if site.TechStack != "" && site.TechStack != "unknown" {
		return site.TechStack
	}
	for _, d := range site.Domains {
		if st := global.get(d); st != "" {
			return st
		}
	}
	return ""
}

func buildTechStackPruneSecLang(cfg *Config) string {
	var sb strings.Builder
	sb.WriteString("\n# KWAF tech stack tag pruning (Host-scoped, one ctl per rule)\n")
	idx := 0
	for _, site := range cfg.Sites {
		if site == nil || !site.TechStackPrune {
			continue
		}
		stack := effectiveSiteStack(globalTechStacks, site)
		tags := stackRemoveTags[stack]
		if len(tags) == 0 {
			continue
		}
		for _, d := range site.Domains {
			cond := hostMatchCondition(d)
			if cond == "" {
				continue
			}
			for _, tag := range tags {
				if idx >= 800 {
					break
				}
				sb.WriteString(cond + " \"id:" + itoaSmall(891000+idx) + ",phase:1,pass,nolog,ctl:ruleRemoveByTag=" + tag + "\"\n")
				idx++
			}
		}
	}
	return sb.String()
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	buf := [12]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// estimatePrunedRuleCount 统计 CRS 文件中带指定 tag 的规则数量，用于面板展示精简收益。
func estimatePrunedRuleCount(stack string) int {
	tags := stackRemoveTags[stack]
	if len(tags) == 0 {
		return 0
	}
	tagSet := map[string]bool{}
	for _, t := range tags {
		tagSet["tag:'"+t+"'"] = true
	}
	seenRule := map[int]bool{}
	for _, f := range listConfFiles(filepath.Join(CRSDir, "rules")) {
		txt := readText(f)
		curID := 0
		for _, line := range strings.Split(txt, "\n") {
			trim := strings.TrimSpace(line)
			if strings.HasPrefix(trim, "SecRule") {
				if m := ruleIDRegex.FindStringSubmatch(trim); len(m) > 1 {
					curID, _ = strconv.Atoi(m[1])
				}
			}
			for tag := range tagSet {
				if strings.Contains(line, tag) && curID > 0 {
					seenRule[curID] = true
				}
			}
		}
	}
	return len(seenRule)
}

func (s *techStackStore) summary(cfg *Config) map[string]interface{} {
	s.mu.Lock()
	s.loadLocked()
	out := map[string]interface{}{}
	for host, info := range s.items {
		cp := *info
		out[host] = map[string]interface{}{
			"stack":      cp.Stack,
			"confidence": cp.Confidence,
			"signals":    cp.Signals,
			"updated_at": cp.UpdatedAt,
		}
	}
	s.mu.Unlock()

	sites := []map[string]interface{}{}
	for name, sc := range cfg.Sites {
		eff := effectiveSiteStack(s, sc)
		sites = append(sites, map[string]interface{}{
			"site":        name,
			"configured":  sc.TechStack,
			"detected":    eff,
			"prune":       sc.TechStackPrune,
			"prune_tags":  stackRemoveTags[eff],
			"est_removed": estimatePrunedRuleCount(eff),
		})
	}
	return map[string]interface{}{"ok": true, "hosts": out, "sites": sites}
}

func techStackPruneFingerprint(cfg *Config) string {
	var parts []string
	for name, s := range cfg.Sites {
		if s == nil || !s.TechStackPrune {
			continue
		}
		parts = append(parts, name+"="+effectiveSiteStack(globalTechStacks, s))
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func (a *App) refreshTechStackPruning() {
	cfg := a.getConfig()
	need := false
	for _, s := range cfg.Sites {
		if s != nil && s.TechStackPrune {
			need = true
			break
		}
	}
	if !need {
		return
	}
	fp := techStackPruneFingerprint(cfg)
	globalTechStacks.mu.Lock()
	prev := globalTechStacks.lastPruneFP
	globalTechStacks.lastPruneFP = fp
	globalTechStacks.mu.Unlock()
	if prev != "" && prev != fp {
		if _, err := a.applyNewConfig(cloneConfig(cfg)); err != nil {
			log.Printf("[kwafd] 技术栈裁剪自动重编译失败: %v", err)
		} else {
			log.Printf("[kwafd] 检测到站点技术栈变化，已自动更新规则裁剪范围")
		}
	}
}
