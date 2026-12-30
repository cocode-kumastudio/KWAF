package main

import (
	"bytes"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Nginx mirror 旁路观察接入：
// 用户将 Nginx mirror 子请求指向本机回环端口（默认 127.0.0.1:18081），kwafd 只做离线规则检测并立即返回 204，
// 不占用回源、不影响线上请求延迟、不触发封禁，输出「假设开启 WAF 会拦多少、误伤多少、Top 规则」的评估报告。

type mirrorSample struct {
	Time   string `json:"time"`
	Host   string `json:"host"`
	URI    string `json:"uri"`
	IP     string `json:"ip"`
	RuleID int    `json:"rule_id"`
	Msg    string `json:"msg"`
	Action string `json:"action"` // would_block / observe_hit
}

type mirrorStats struct {
	mu         sync.Mutex
	startedAt  int64
	total      int64
	wouldBlock int64
	observeHit int64
	allow      int64
	byRule     map[int]int64
	ruleMsg    map[int]string
	topURIs    map[string]int64
	recent     []mirrorSample
	queue      chan *mirrorJob
	workers    int
}

type mirrorJob struct {
	method  string
	uri     string
	host    string
	remote  string
	headers http.Header
	body    []byte
}

var globalMirror = &mirrorStats{
	startedAt: time.Now().Unix(),
	byRule:    map[int]int64{},
	ruleMsg:   map[int]string{},
	topURIs:   map[string]int64{},
	queue:     make(chan *mirrorJob, 2048),
}

func (m *mirrorStats) startWorkers(a *App) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.workers > 0 {
		return
	}
	for i := 0; i < 4; i++ {
		m.workers++
		go m.worker(a)
	}
}

func (m *mirrorStats) worker(a *App) {
	for job := range m.queue {
		r, err := http.NewRequest(job.method, "http://"+job.host+job.uri, bytes.NewReader(job.body))
		if err != nil {
			continue
		}
		r.Host = job.host
		r.RemoteAddr = job.remote
		r.Header = job.headers
		cfg := a.getConfig()
		ir, err := a.engine.InspectRequest(r, cfg.BodyLimitBytes)
		m.mu.Lock()
		m.total++
		m.mu.Unlock()
		if err != nil {
			continue
		}
		hit := ir.interrupted != nil
		rid, msg := 0, ""
		if hit {
			rid, msg = selectPrimaryBlockRule(ir.interrupted.RuleID, ir.matches)
		}
		ir.Close()
		m.mu.Lock()
		if hit {
			m.wouldBlock++
			m.byRule[rid]++
			m.ruleMsg[rid] = msg
			m.topURIs[job.uri]++
			m.recent = append(m.recent, mirrorSample{
				Time: time.Now().Format("15:04:05"), Host: job.host, URI: truncateStr(job.uri, 200),
				IP: extractIP(job.remote), RuleID: rid, Msg: msg, Action: "would_block",
			})
		} else {
			m.allow++
		}
		if len(m.recent) > 50 {
			m.recent = m.recent[len(m.recent)-50:]
		}
		m.mu.Unlock()
	}
}

func (a *App) serveMirror(w http.ResponseWriter, r *http.Request) {
	// 双重保险：仅处理本机回环来源的 mirror 子请求
	directIP := extractIP(r.RemoteAddr)
	if !strings.HasPrefix(directIP, "127.") && directIP != "::1" {
		w.WriteHeader(204)
		return
	}
	if r.Header.Get("X-KWAF-Mirror") == "0" {
		w.WriteHeader(204)
		return
	}
	globalMirror.startWorkers(a)
	bodyLimit := a.getConfig().BodyLimitBytes
	if bodyLimit > 256*1024 {
		bodyLimit = 256 * 1024
	}
	bcReq := withRequestBodyCache(r)
	var bodyBytes []byte
	if r.Body != nil && r.Body != http.NoBody {
		b, _, _ := ensureBodyPrefix(bcReq, bodyLimit)
		bodyBytes = append([]byte(nil), b...)
	}
	uri := r.Header.Get("X-KWAF-Original-URI")
	if uri == "" {
		uri = r.RequestURI
	}
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	remote := r.RemoteAddr
	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		remote = xr + ":0"
	}
	job := &mirrorJob{
		method: r.Method, uri: uri, host: hostOnly(r.Host), remote: remote,
		headers: r.Header.Clone(), body: bodyBytes,
	}
	select {
	case globalMirror.queue <- job:
	default:
		// 队列满时丢弃观察任务，绝不反向影响线上 Nginx
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) mirrorReport() map[string]interface{} {
	globalMirror.mu.Lock()
	defer globalMirror.mu.Unlock()
	runtime := time.Now().Unix() - globalMirror.startedAt
	if runtime < 1 {
		runtime = 1
	}
	type kv struct {
		id  int
		cnt int64
	}
	topRules := make([]map[string]interface{}, 0, len(globalMirror.byRule))
	for id, cnt := range globalMirror.byRule {
		topRules = append(topRules, map[string]interface{}{"rule_id": id, "count": cnt, "msg": globalMirror.ruleMsg[id]})
	}
	sort.Slice(topRules, func(i, j int) bool {
		return topRules[i]["count"].(int64) > topRules[j]["count"].(int64)
	})
	if len(topRules) > 15 {
		topRules = topRules[:15]
	}
	type ukv struct {
		u   string
		cnt int64
	}
	uris := make([]ukv, 0, len(globalMirror.topURIs))
	for u, c := range globalMirror.topURIs {
		uris = append(uris, ukv{u, c})
	}
	sort.Slice(uris, func(i, j int) bool { return uris[i].cnt > uris[j].cnt })
	topURIs := []map[string]interface{}{}
	for i, x := range uris {
		if i >= 15 {
			break
		}
		topURIs = append(topURIs, map[string]interface{}{"uri": x.u, "count": x.cnt})
	}
	wouldBlockRate := 0.0
	if globalMirror.total > 0 {
		wouldBlockRate = float64(globalMirror.wouldBlock) * 100.0 / float64(globalMirror.total)
	}
	recommendation := "建议继续观察，积累更多真实业务样本后再决定是否开启拦截。"
	if globalMirror.total >= 500 && wouldBlockRate < 2.0 {
		recommendation = "样本充足且预估拦截率低于 2%，建议先在单个站点开启「观察模式」，确认无业务异常后再切「拦截模式」。"
	} else if wouldBlockRate >= 2.0 {
		recommendation = "预估拦截率偏高，建议先查看下方高频命中规则并配置精准加白，再开启拦截模式。"
	}
	return map[string]interface{}{
		"ok":              true,
		"enabled":         a.getConfig().MirrorEnabled,
		"listen":          a.getConfig().MirrorListen,
		"window_sec":      runtime,
		"total":           globalMirror.total,
		"would_block":     globalMirror.wouldBlock,
		"allow":           globalMirror.allow,
		"would_block_pct": wouldBlockRate,
		"qps":             float64(globalMirror.total) / float64(runtime),
		"top_rules":       topRules,
		"top_uris":        topURIs,
		"recent":          append([]mirrorSample(nil), globalMirror.recent...),
		"recommendation":  recommendation,
	}
}

func (m *mirrorStats) resetStats() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startedAt = time.Now().Unix()
	m.total, m.wouldBlock, m.observeHit, m.allow = 0, 0, 0, 0
	m.byRule = map[int]int64{}
	m.ruleMsg = map[int]string{}
	m.topURIs = map[string]int64{}
	m.recent = nil
}
