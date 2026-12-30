package main

import (
	"bufio"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Prometheus 指标 + 零锁热路径原子直方图 + 24 小时分钟级延迟曲线（后台每 10s 取增量生成一个点，请求路径零锁开销）。

var histogramBounds = []float64{0.0002, 0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

type atomicHistogram struct {
	buckets []atomic.Uint64
	count   atomic.Uint64
	sumNs   atomic.Int64
}

type kwafMetrics struct {
	requestsTotal atomic.Uint64
	blockedTotal  atomic.Uint64
	allowedTotal  atomic.Uint64
	observedTotal atomic.Uint64
	bodyRejected  atomic.Uint64
	shadowHits    atomic.Uint64
	mirrorTotal   atomic.Uint64
	mirrorBlocked atomic.Uint64
	uploadScanned atomic.Uint64
	inspectHist   *atomicHistogram
	upstreamHist  *atomicHistogram

	srvMu      sync.Mutex
	srv        *http.Server
	ln         net.Listener
	listenAddr string

	tsMu     sync.Mutex
	series   []metricSeriesPoint
	lastSnap atomicSnapshot
}

type atomicSnapshot struct {
	ts        int64
	req       uint64
	blocked   uint64
	bodyRej   uint64
	shadow    uint64
	inspectC  [15]uint64
	upstreamC [15]uint64
}

type metricSeriesPoint struct {
	TS          int64   `json:"ts"`
	Req         uint64  `json:"req"`
	Blocked     uint64  `json:"blocked"`
	InspectP95  float64 `json:"inspect_p95_ms"`
	InspectP99  float64 `json:"inspect_p99_ms"`
	UpstreamP95 float64 `json:"upstream_p95_ms"`
}

func newAtomicHistogram() *atomicHistogram {
	h := &atomicHistogram{buckets: make([]atomic.Uint64, len(histogramBounds)+1)}
	return h
}

func (h *atomicHistogram) observe(d time.Duration) {
	sec := d.Seconds()
	idx := len(histogramBounds)
	for i, b := range histogramBounds {
		if sec <= b {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
	h.count.Add(1)
	h.sumNs.Add(int64(d))
}

func (h *atomicHistogram) quantile(q float64) float64 {
	total := h.count.Load()
	if total == 0 {
		return 0
	}
	target := uint64(math.Ceil(float64(total) * q))
	var cum uint64
	prev := 0.0
	for i, b := range histogramBounds {
		c := h.buckets[i].Load()
		if cum+c >= target && c > 0 {
			// 桶内线性插值估算分位值
			frac := float64(target-cum) / float64(c)
			val := prev + frac*(b-prev)
			return val * 1000.0
		}
		cum += c
		prev = b
	}
	// +Inf 桶
	last := prev
	for i := 0; i < len(h.buckets); i++ {
		_ = i
	}
	infCount := h.buckets[len(histogramBounds)].Load()
	if infCount > 0 && target > cum-infCount {
		return last * 1.5 * 1000.0
	}
	return last * 1000.0
}

func (h *atomicHistogram) snapshotCounts() [15]uint64 {
	var out [15]uint64
	for i := range h.buckets {
		out[i] = h.buckets[i].Load()
	}
	return out
}

func newKWAFMetrics() *kwafMetrics {
	return &kwafMetrics{inspectHist: newAtomicHistogram(), upstreamHist: newAtomicHistogram()}
}

func (a *App) getMetrics() *kwafMetrics {
	a.metricsOnce.Do(func() {
		a.metrics = newKWAFMetrics()
	})
	return a.metrics
}

// metricsResponseWriter 统计响应状态码，同时透传 Hijacker（WebSocket 101 升级必需）与 Flusher（SSE 必需）。
type metricsResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *metricsResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *metricsResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *metricsResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *metricsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("underlying ResponseWriter does not support Hijacker")
}

func (w *metricsResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// recordRequestMeta 由 ServeHTTP 各分支调用，统计核心指标。
func (m *kwafMetrics) recordInspect(d time.Duration) {
	m.inspectHist.observe(d)
}

func (m *kwafMetrics) recordUpstream(d time.Duration) {
	m.upstreamHist.observe(d)
}

func (m *kwafMetrics) tickTimeSeries(bansCount int, activeConns int64) {
	nowMin := time.Now().Truncate(time.Minute).Unix()
	m.tsMu.Lock()
	defer m.tsMu.Unlock()
	snap := atomicSnapshot{
		ts:        nowMin,
		req:       m.requestsTotal.Load(),
		blocked:   m.blockedTotal.Load(),
		bodyRej:   m.bodyRejected.Load(),
		shadow:    m.shadowHits.Load(),
		inspectC:  m.inspectHist.snapshotCounts(),
		upstreamC: m.upstreamHist.snapshotCounts(),
	}
	var deltaReq, deltaBlocked uint64
	var di [15]uint64
	var du [15]uint64
	if m.lastSnap.ts > 0 {
		deltaReq = snap.req - m.lastSnap.req
		deltaBlocked = snap.blocked - m.lastSnap.blocked
		for i := range di {
			di[i] = snap.inspectC[i] - m.lastSnap.inspectC[i]
			du[i] = snap.upstreamC[i] - m.lastSnap.upstreamC[i]
		}
	} else {
		deltaReq = snap.req
		deltaBlocked = snap.blocked
		di = snap.inspectC
		du = snap.upstreamC
	}
	m.lastSnap = snap

	pt := metricSeriesPoint{
		TS:          nowMin,
		Req:         deltaReq,
		Blocked:     deltaBlocked,
		InspectP95:  histogramQuantileFromArr(di, 0.95),
		InspectP99:  histogramQuantileFromArr(di, 0.99),
		UpstreamP95: histogramQuantileFromArr(du, 0.95),
	}
	if n := len(m.series); n > 0 && m.series[n-1].TS == nowMin {
		m.series[n-1] = pt
	} else {
		m.series = append(m.series, pt)
	}
	if len(m.series) > 1440 {
		m.series = m.series[len(m.series)-1440:]
	}
}

func histogramQuantileFromArr(cum [15]uint64, q float64) float64 {
	total := uint64(0)
	for _, v := range cum {
		total += v
	}
	if total == 0 {
		return 0
	}
	target := uint64(math.Ceil(float64(total) * q))
	var acc uint64
	prev := 0.0
	for i, b := range histogramBounds {
		c := cum[i]
		if acc+c >= target && c > 0 {
			frac := float64(target-acc) / float64(c)
			v := (prev + frac*(b-prev)) * 1000.0
			return math.Round(v*100) / 100
		}
		acc += c
		prev = b
	}
	return prev * 1.5
}

func (m *kwafMetrics) latencySummary() map[string]interface{} {
	return map[string]interface{}{
		"inspect_p50_ms":  math.Round(m.inspectHist.quantile(0.50)*100) / 100,
		"inspect_p95_ms":  math.Round(m.inspectHist.quantile(0.95)*100) / 100,
		"inspect_p99_ms":  math.Round(m.inspectHist.quantile(0.99)*100) / 100,
		"inspect_avg_ms":  avgMs(m.inspectHist),
		"upstream_p95_ms": math.Round(m.upstreamHist.quantile(0.95)*100) / 100,
		"upstream_avg_ms": avgMs(m.upstreamHist),
		"inspect_count":   m.inspectHist.count.Load(),
	}
}

func avgMs(h *atomicHistogram) float64 {
	c := h.count.Load()
	if c == 0 {
		return 0
	}
	return math.Round(float64(h.sumNs.Load())/float64(c)/1e6*100) / 100
}

func (m *kwafMetrics) Apply(cfg *Config) {
	addr := strings.TrimSpace(cfg.MetricsListen)
	m.srvMu.Lock()
	defer m.srvMu.Unlock()
	if m.listenAddr == addr && m.srv != nil {
		return
	}
	if m.srv != nil {
		shutdownServer(m.srv)
		m.srv = nil
		m.ln = nil
		m.listenAddr = ""
	}
	if addr == "" {
		return
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return // 指标端口默认强制仅监听回环，避免暴露内部信息
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(m.prometheusText(len(m.getBans()))))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	m.srv = srv
	m.ln = ln
	m.listenAddr = addr
	go func() {
		_ = srv.Serve(ln)
	}()
}

var metricsBansProvider func() []*BanEntry

func (m *kwafMetrics) getBans() []*BanEntry {
	if metricsBansProvider != nil {
		return metricsBansProvider()
	}
	return nil
}

func (m *kwafMetrics) prometheusText(activeBans int) string {
	var sb strings.Builder
	writeCounter := func(name, help string, val uint64) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, val)
	}
	writeCounter("kwaf_requests_total", "Total HTTP requests processed by KWAF", m.requestsTotal.Load())
	writeCounter("kwaf_blocked_total", "Total requests blocked or rate limited by KWAF", m.blockedTotal.Load())
	writeCounter("kwaf_allowed_total", "Total requests allowed by KWAF", m.allowedTotal.Load())
	writeCounter("kwaf_observed_total", "Total requests observed without blocking", m.observedTotal.Load())
	writeCounter("kwaf_body_rejected_total", "Requests rejected by body limit policy (HTTP 413)", m.bodyRejected.Load())
	writeCounter("kwaf_shadow_hits_total", "Shadow mode rule matches that were not blocked", m.shadowHits.Load())
	writeCounter("kwaf_mirror_total", "Mirrored requests inspected in passive observation mode", m.mirrorTotal.Load())
	writeCounter("kwaf_mirror_would_block_total", "Mirrored requests that would have been blocked", m.mirrorBlocked.Load())

	writeHist := func(name, help string, h *atomicHistogram) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s histogram\n", name, help, name)
		var cum uint64
		for i, b := range histogramBounds {
			cum += h.buckets[i].Load()
			fmt.Fprintf(&sb, "%s_bucket{le=\"%s\"} %d\n", name, strconv.FormatFloat(b, 'g', -1, 64), cum)
		}
		cum += h.buckets[len(histogramBounds)].Load()
		fmt.Fprintf(&sb, "%s_bucket{le=\"+Inf\"} %d\n%s_count %d\n%s_sum %.6f\n", name, cum, name, cum, name, float64(h.sumNs.Load())/1e9)
	}
	writeHist("kwaf_inspect_duration_seconds", "KWAF rule inspection duration in seconds", m.inspectHist)
	writeHist("kwaf_upstream_duration_seconds", "Upstream header response duration in seconds", m.upstreamHist)
	fmt.Fprintf(&sb, "# TYPE kwaf_active_bans gauge\nkwaf_active_bans %d\n", activeBans)
	sb.WriteString("# TYPE kwaf_limiter_shards gauge\nkwaf_limiter_shards 64\n")
	return sb.String()
}

func (m *kwafMetrics) seriesReport(hours int) map[string]interface{} {
	if hours <= 0 || hours > 24 {
		hours = 24
	}
	m.tsMu.Lock()
	out := make([]metricSeriesPoint, 0, len(m.series))
	for _, p := range m.series {
		if time.Since(time.Unix(p.TS, 0)) <= time.Duration(hours)*time.Hour {
			out = append(out, p)
		}
	}
	m.tsMu.Unlock()
	// 找出最近一小时峰值与均值
	var maxReq uint64
	var sumP95 float64
	var cnt int
	for _, p := range out {
		if p.Req > maxReq {
			maxReq = p.Req
		}
		if p.InspectP95 > 0 {
			sumP95 += p.InspectP95
			cnt++
		}
	}
	avgP95 := 0.0
	if cnt > 0 {
		avgP95 = math.Round(sumP95/float64(cnt)*100) / 100
	}
	return map[string]interface{}{
		"ok":             true,
		"hours":          hours,
		"points":         out,
		"summary":        m.latencySummary(),
		"max_minute_req": maxReq,
		"avg_p95_ms":     avgP95,
	}
}
