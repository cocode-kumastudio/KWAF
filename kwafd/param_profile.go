package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cfSingleQuote uint32 = 1 << iota
	cfDoubleQuote
	cfAngle
	cfBacktick
	cfSemicolon
	cfPipe
	cfTraversal
	cfSQLComment
	cfCmdSubst
	cfUnionSelect
)

var (
	uuidSegRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexSegRe  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	dateSegRe = regexp.MustCompile(`^20\d{2}-\d{2}-\d{2}`)
	numSegRe  = regexp.MustCompile(`^\d+$`)
	b64SegRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)

	exploitSQLiRe   = regexp.MustCompile(`(?i)(union\s+(all\s+)?select|['"]\s*(or|and)\s+['"]?\d|information_schema|sleep\s*\(\s*\d+\s*\)|benchmark\s*\(|extractvalue\s*\(|updatexml\s*\(|--\s)`)
	exploitXSSRe    = regexp.MustCompile(`(?i)(<script\b|javascript\s*:|<img[^>]+\sonerror=|on\w+\s*=\s*["']?\s*alert)`)
	exploitTraverRe = regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e(%2f|/)|/etc/passwd|boot\.ini)`)
	exploitCmdRe    = regexp.MustCompile(`(?i)([;&|]\s*(cat|id|whoami|uname|wget|curl|bash|sh|powershell|cmd\.exe)\b|\$\([^)]{1,80}\)|` + "`[^`]{1,80}`" + `)`)
	exploitSSTIRe   = regexp.MustCompile(`(\{\{[^}]{1,60}\}\}|\$\{[^}]{1,60}\})`)
)

type paramStat struct {
	Host       string `json:"host"`
	Template   string `json:"template"`
	Name       string `json:"name"`
	Samples    int    `json:"samples"`
	FirstSeen  int64  `json:"first_seen"`
	LastSeen   int64  `json:"last_seen"`
	MaxLen     int    `json:"max_len"`
	MinLen     int    `json:"min_len"`
	CharFlags  uint32 `json:"char_flags"`
	IntCount   int    `json:"int_count"`
	AlphaCount int    `json:"alpha_count"`
}

type paramAnomalyRecord struct {
	Time     string `json:"time"`
	Host     string `json:"host"`
	Template string `json:"template"`
	Param    string `json:"param"`
	Reason   string `json:"reason"`
	Value    string `json:"value"`
}

type paramProfileSnapshot struct {
	Stats   []*paramStat `json:"stats"`
	SavedAt int64        `json:"saved_at"`
}

type ParamProfiler struct {
	mu       sync.RWMutex
	stats    map[string]*paramStat
	recent   []paramAnomalyRecord
	filePath string
	dirty    bool
}

func newParamProfiler(filePath string) *ParamProfiler {
	if filePath == "" {
		filePath = dataFilePath("param_profiles.json")
	}
	p := &ParamProfiler{
		stats:    map[string]*paramStat{},
		filePath: filePath,
	}
	p.load()
	return p
}

func paramKey(host, tmpl, name string) string {
	return host + "\x00" + tmpl + "\x00" + name
}

func normalizeURITemplate(path string) string {
	if path == "" || path == "/" {
		return "/"
	}
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		switch {
		case numSegRe.MatchString(seg):
			seg = "{num}"
		case uuidSegRe.MatchString(seg):
			seg = "{uuid}"
		case hexSegRe.MatchString(seg):
			seg = "{hex}"
		case dateSegRe.MatchString(seg):
			seg = "{date}"
		case len(seg) >= 24 && b64SegRe.MatchString(seg):
			seg = "{str}"
		}
		out = append(out, seg)
		if len(out) >= 10 {
			break
		}
	}
	if len(out) == 0 {
		return "/"
	}
	return "/" + strings.Join(out, "/")
}

func dangerCharFlags(v string) uint32 {
	l := strings.ToLower(v)
	var f uint32
	if strings.ContainsRune(v, '\'') {
		f |= cfSingleQuote
	}
	if strings.ContainsRune(v, '"') {
		f |= cfDoubleQuote
	}
	if strings.ContainsAny(v, "<>") {
		f |= cfAngle
	}
	if strings.ContainsRune(v, '`') {
		f |= cfBacktick
	}
	if strings.ContainsRune(v, ';') {
		f |= cfSemicolon
	}
	if strings.ContainsRune(v, '|') {
		f |= cfPipe
	}
	if strings.Contains(l, "../") || strings.Contains(l, `..\`) || strings.Contains(l, "%2e%2e") {
		f |= cfTraversal
	}
	if strings.Contains(l, "/*") || strings.Contains(l, "--") {
		f |= cfSQLComment
	}
	if strings.Contains(l, "$(") || strings.Contains(l, "${") {
		f |= cfCmdSubst
	}
	if strings.Contains(l, "union ") || strings.Contains(l, "union%20") {
		f |= cfUnionSelect
	}
	return f
}

func (p *ParamProfiler) load() {
	b, err := os.ReadFile(p.filePath)
	if err != nil {
		return
	}
	var snap paramProfileSnapshot
	if json.Unmarshal(b, &snap) != nil {
		return
	}
	for _, s := range snap.Stats {
		if s != nil && s.Host != "" && s.Name != "" {
			p.stats[paramKey(s.Host, s.Template, s.Name)] = s
		}
	}
}

func (p *ParamProfiler) SaveIfDirty() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.dirty {
		return
	}
	snap := paramProfileSnapshot{SavedAt: time.Now().Unix(), Stats: make([]*paramStat, 0, len(p.stats))}
	count := 0
	for _, s := range p.stats {
		if count >= 50000 {
			break
		}
		snap.Stats = append(snap.Stats, s)
		count++
	}
	if saveJSONAtomic(p.filePath, snap, 0600) == nil {
		p.dirty = false
	}
}

func (p *ParamProfiler) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stats = map[string]*paramStat{}
	p.recent = nil
	p.dirty = true
	_ = saveJSONAtomic(p.filePath, paramProfileSnapshot{SavedAt: time.Now().Unix(), Stats: []*paramStat{}}, 0600)
	p.dirty = false
}

func (p *ParamProfiler) StatsSummary(minSamples ...int) map[string]interface{} {
	threshold := 100
	if len(minSamples) > 0 && minSamples[0] > 0 {
		threshold = minSamples[0]
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	endpoints := map[string]bool{}
	var totalSamples, learned int
	for _, s := range p.stats {
		endpoints[s.Host+"|"+s.Template] = true
		totalSamples += s.Samples
		if s.Samples >= threshold {
			learned++
		}
	}
	recent := make([]paramAnomalyRecord, len(p.recent))
	copy(recent, p.recent)
	return map[string]interface{}{
		"param_count":      len(p.stats),
		"endpoint_count":   len(endpoints),
		"total_samples":    totalSamples,
		"converged_est":    learned,
		"recent_anomalies": recent,
	}
}

// extractRequestParams 提取 query、form 与简单 JSON 顶层字段参数（值截断 512 字节）
func extractRequestParams(r *http.Request, bodyBytes []byte) map[string][]string {
	out := map[string][]string{}
	add := func(k, v string) {
		if k == "" {
			return
		}
		if len(v) > 512 {
			v = v[:512]
		}
		out[k] = append(out[k], v)
	}
	if r.URL != nil {
		for k, vs := range r.URL.Query() {
			for _, v := range vs {
				add(k, v)
			}
		}
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if len(bodyBytes) > 0 && len(bodyBytes) <= 512*1024 {
		if strings.Contains(ct, "application/x-www-form-urlencoded") {
			if vals, err := url.ParseQuery(string(bodyBytes)); err == nil {
				for k, vs := range vals {
					for _, v := range vs {
						add(k, v)
					}
				}
			}
		} else if strings.Contains(ct, "application/json") {
			var m map[string]interface{}
			if json.Unmarshal(bodyBytes, &m) == nil {
				for k, v := range m {
					switch t := v.(type) {
					case string:
						add(k, t)
					case float64:
						add(k, strconv.FormatFloat(t, 'f', -1, 64))
					case bool:
						add(k, strconv.FormatBool(t))
					}
				}
			}
		}
	}
	return out
}

// Learn 仅对未拦截且上游返回 2xx/3xx 的正常流量做参数学习
func (p *ParamProfiler) Learn(host, path string, params map[string][]string) {
	if len(params) == 0 {
		return
	}
	tmpl := normalizeURITemplate(path)
	now := time.Now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	for name, vs := range params {
		k := paramKey(host, tmpl, name)
		s := p.stats[k]
		if s == nil {
			s = &paramStat{Host: host, Template: tmpl, Name: name, FirstSeen: now, MinLen: 1 << 30}
			p.stats[k] = s
		}
		for _, v := range vs {
			s.Samples++
			s.LastSeen = now
			l := len(v)
			if l > s.MaxLen {
				s.MaxLen = l
			}
			if l < s.MinLen {
				s.MinLen = l
			}
			s.CharFlags |= dangerCharFlags(v)
			if isPureIntStr(v) {
				s.IntCount++
			} else {
				s.AlphaCount++
			}
		}
	}
	p.dirty = true
}

func isPureIntStr(v string) bool {
	if v == "" || len(v) > 18 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// Check 返回该请求参数触发的画像异常列表（仅在对应参数画像已收敛时启用拦截判断）
func (p *ParamProfiler) Check(host, path string, params map[string][]string, bcfg AdvancedConfig) []string {
	tmpl := normalizeURITemplate(path)
	now := time.Now().Unix()
	p.mu.RLock()

	var reasons []string
	type pendingAnom struct{ name, reason, val string }
	var pending []pendingAnom

	hasConverged := false
	for _, s := range p.stats {
		if s.Host == host && s.Template == tmpl && s.Samples >= bcfg.ParamProfileMinSamples && now-s.FirstSeen >= int64(bcfg.ParamProfileWarmupSec) {
			hasConverged = true
			break
		}
	}
	if !hasConverged {
		p.mu.RUnlock()
		return nil
	}

	recordAnomaly := func(name, reason, val string) {
		reasons = append(reasons, name+": "+reason)
		pending = append(pending, pendingAnom{name, reason, val})
	}

	for name, vs := range params {
		s := p.stats[paramKey(host, tmpl, name)]
		if s == nil {
			if bcfg.ParamProfileStrictNewParams {
				for _, v := range vs {
					recordAnomaly(name, "出现未学习的参数名（严格模式）", v)
				}
			}
			continue
		}
		if s.Samples < bcfg.ParamProfileMinSamples || now-s.FirstSeen < int64(bcfg.ParamProfileWarmupSec) {
			continue
		}
		for _, v := range vs {
			flags := dangerCharFlags(v)
			if flags&^s.CharFlags != 0 {
				switch {
				case exploitSQLiRe.MatchString(v):
					recordAnomaly(name, "参数画像异常：数值/常规参数中出现训练期未见的 SQL 注入结构", v)
				case exploitXSSRe.MatchString(v):
					recordAnomaly(name, "参数画像异常：常规参数中出现训练期未见的 XSS 脚本结构", v)
				case exploitTraverRe.MatchString(v):
					recordAnomaly(name, "参数画像异常：参数中出现训练期未见的路径穿越序列", v)
				case exploitCmdRe.MatchString(v):
					recordAnomaly(name, "参数画像异常：参数中出现训练期未见的命令注入/替换结构", v)
				case exploitSSTIRe.MatchString(v):
					recordAnomaly(name, "参数画像异常：参数中出现模板注入表达式", v)
				}
			}
			maxAllowed := s.MaxLen*4 + 128
			if maxAllowed < 256 {
				maxAllowed = 256
			}
			if len(v) > maxAllowed {
				recordAnomaly(name, "参数长度显著偏离历史画像", v)
			}
		}
	}
	p.mu.RUnlock()

	if len(pending) > 0 {
		p.mu.Lock()
		for _, it := range pending {
			p.recent = append([]paramAnomalyRecord{{
				Time: time.Now().Format("2006-01-02 15:04:05"), Host: host, Template: tmpl,
				Param: it.name, Reason: it.reason, Value: truncateStr(it.val, 120),
			}}, p.recent...)
		}
		if len(p.recent) > 200 {
			p.recent = p.recent[:200]
		}
		p.mu.Unlock()
	}
	return reasons
}
