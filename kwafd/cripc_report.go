package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// 本地节流窗口略低于服务端阈值（服务端 500/h、10 分钟 220 条突发熔断），从源头避免 429。
	cripReportMaxPerHour     = 480
	cripReportMaxPer10Min    = 200
	cripReportBatchMax       = 100 // 单请求上报上限（服务端单请求最大 200）
	cripReportQueueCap       = 2000
	cripReportHistoryCap     = 300
	cripReportCooldownSec    = 24 * 3600
	cripReportEventMaxAgeSec = 5 * 3600 // 服务端拒绝 6 小时以前的事件，提前本地淘汰
)

type cripReportItem struct {
	IP  string `json:"ip"`
	Sig string `json:"sig"`
	TS  int64  `json:"ts"`
}

type cripReportHistoryItem struct {
	IP      string `json:"ip"`
	Sig     string `json:"sig"`
	TS      int64  `json:"ts"`
	SentAt  int64  `json:"sent_at"`
	Revoked bool   `json:"revoked"`
}

type cripReporterDisk struct {
	NodeID     string                   `json:"node_id"`
	NodeSecret string                   `json:"node_secret"`
	Pending    []cripReportItem         `json:"pending"`
	History    []cripReportHistoryItem  `json:"history"`
	SendTimes  []int64                  `json:"send_times"`
}

// CRIPCReporter 是 Opt-in 社区匿名联防上报器。
// 隐私边界：发往 CRIPC 的每条上报严格只包含 ip、sig、ts 三个字段，绝不携带域名、URI、UA、Cookie 或正文。
type CRIPCReporter struct {
	mu         sync.Mutex
	nodeID     string
	nodeSecret string
	pending    []cripReportItem
	pendingIPs map[string]struct{}
	history    []cripReportHistoryItem
	sendTimes  []int64
	cooldown   map[string]int64

	backoffUntil int64
	failCount    int
	lastError    string
	lastSentAt   int64
	lastBatchNum int

	inbox   chan SecurityEvent
	trigger chan struct{}

	httpClient *http.Client
	nowFn      func() int64

	statIngested atomic.Int64
	statFiltered atomic.Int64
	statDropped  atomic.Int64
	statSent     atomic.Int64
	statRevoked  atomic.Int64
}

func (a *App) getCRIPCReporter() *CRIPCReporter {
	a.reportOnce.Do(func() {
		r := &CRIPCReporter{
			pendingIPs: make(map[string]struct{}),
			cooldown:   make(map[string]int64),
			inbox:      make(chan SecurityEvent, 4096),
			trigger:    make(chan struct{}, 1),
			httpClient: &http.Client{
				Timeout: 30 * time.Second,
				Transport: &http.Transport{
					MaxIdleConns:        4,
					MaxIdleConnsPerHost: 2,
					IdleConnTimeout:     60 * time.Second,
				},
			},
			nowFn: func() int64 { return time.Now().Unix() },
		}
		r.loadDisk(cripReportPath())
		r.ensureIdentityLocked()
		if a.events != nil {
			a.events.SetReportHook(r.observeEvent)
		}
		a.report = r
	})
	return a.report
}

func cripReportPath() string {
	return filepath.Join(DataDir, "cripc_reporter.json")
}

func newNodeUUIDV4() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%08x-4000-8000-9000-%012x", time.Now().UnixNano(), time.Now().UnixNano()&0xffffffffffff)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newNodeSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (r *CRIPCReporter) ensureIdentityLocked() bool {
	changed := false
	if len(r.nodeID) != 36 {
		r.nodeID = newNodeUUIDV4()
		changed = true
	}
	if len(r.nodeSecret) != 64 {
		r.nodeSecret = newNodeSecret()
		changed = true
	}
	if r.pendingIPs == nil {
		r.pendingIPs = make(map[string]struct{})
		for _, it := range r.pending {
			r.pendingIPs[it.IP] = struct{}{}
		}
	}
	if r.cooldown == nil {
		r.cooldown = make(map[string]int64)
	}
	return changed
}

func (r *CRIPCReporter) loadDisk(path string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, err := os.ReadFile(path)
	if err != nil {
		r.pending = nil
		r.history = nil
		r.sendTimes = nil
		r.ensureIdentityLocked()
		return
	}
	var d cripReporterDisk
	if err := json.Unmarshal(b, &d); err != nil {
		r.ensureIdentityLocked()
		return
	}
	r.nodeID = strings.ToLower(strings.TrimSpace(d.NodeID))
	r.nodeSecret = strings.ToLower(strings.TrimSpace(d.NodeSecret))
	r.pending = d.Pending
	r.history = d.History
	r.sendTimes = d.SendTimes
	r.ensureIdentityLocked()
	now := r.nowFn()
	r.cooldown = make(map[string]int64)
	for _, h := range r.history {
		if !h.Revoked && now-h.SentAt < cripReportCooldownSec {
			if h.SentAt > r.cooldown[h.IP] {
				r.cooldown[h.IP] = h.SentAt
			}
		}
	}
	r.rebuildPendingIndexLocked()
	r.pruneLocked(now)
}

func (r *CRIPCReporter) rebuildPendingIndexLocked() {
	r.pendingIPs = make(map[string]struct{}, len(r.pending))
	for _, it := range r.pending {
		r.pendingIPs[it.IP] = struct{}{}
	}
}

func (r *CRIPCReporter) persistLocked() {
	d := cripReporterDisk{
		NodeID: r.nodeID, NodeSecret: r.nodeSecret,
		Pending: r.pending, History: r.history, SendTimes: r.sendTimes,
	}
	if err := saveJSONAtomic(cripReportPath(), d, 0600); err != nil {
		log.Printf("[kwafd] CRIPC 上报器本地状态保存失败: %v", err)
	}
}

// observeEvent 由 EventLog 非阻塞回调：绝不执行网络、磁盘或重计算操作。
func (r *CRIPCReporter) observeEvent(ev SecurityEvent) {
	select {
	case r.inbox <- ev:
	default:
		r.statDropped.Add(1)
	}
}

func inIntRange(v int, ranges [][2]int) bool {
	for _, rr := range ranges {
		if v >= rr[0] && v <= rr[1] {
			return true
		}
	}
	return false
}

var (
	cripStrongRuleRanges = [][2]int{
		{930100, 930999}, {931100, 931199}, {932000, 932999},
		{933000, 933999}, {934000, 934999}, {942000, 942999}, {944000, 944999},
	}
	cripXSSRuleRanges = [][2]int{{941100, 941999}}
)

// classifyCRIPCReportEvent 把本地安全事件映射为脱敏攻击类别/CRS 规则族 ID；不含任何载荷或请求细节。
func classifyCRIPCReportEvent(a *App, ev SecurityEvent) (string, string, bool) {
	// 防止把 CRIPC 自身拦截事件再上报回 CRIPC 形成正反馈放大
	if ev.Category == "cripc" || (ev.RuleID >= 977101 && ev.RuleID <= 977103) {
		return "", "", false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ev.IP))
	if err != nil || !isCRIPSafeIP(addr) {
		return "", "", false
	}
	ipStr := addr.Unmap().String()
	for _, p := range cripcCFPrefixes {
		if p.Contains(addr.Unmap()) {
			return "", "", false
		}
	}
	if a != nil && a.isWhitelisted(ipStr) {
		return "", "", false
	}

	ids := append([]int(nil), ev.RuleIDs...)
	if ev.RuleID > 0 {
		ids = append(ids, ev.RuleID)
	}
	// 1. 高特异性 CRS 规则族优先
	for _, id := range ids {
		if inIntRange(id, cripStrongRuleRanges[:]) {
			return ipStr, "crs:" + strconv.Itoa(id), true
		}
	}
	// 2. 蜜饵与蜜饵凭证陷阱（天然零正常流量）
	if ev.Category == "honeypot" || ev.Category == "honey_cred" {
		return ipStr, "honeypot", true
	}
	// 3. 明确扫描器特征
	if ev.Category == "scanner" {
		return ipStr, "scanner", true
	}
	// 4. XSS 单独分级（服务端要求 >=5 ASN 且仅入 scanner 收紧频率层）
	for _, id := range ids {
		if inIntRange(id, cripXSSRuleRanges) {
			return ipStr, "xss", true
		}
	}
	return "", "", false
}

func (r *CRIPCReporter) drainInbox(a *App, maxNum int) {
	for i := 0; i < maxNum; i++ {
		select {
		case ev := <-r.inbox:
			r.statIngested.Add(1)
			ipStr, sig, ok := classifyCRIPCReportEvent(a, ev)
			if !ok {
				r.statFiltered.Add(1)
				continue
			}
			ts := ev.Unix
			now := r.nowFn()
			if ts <= 0 || now-ts > cripReportEventMaxAgeSec || ts > now+600 {
				ts = now
			}
			r.mu.Lock()
			_, inPend := r.pendingIPs[ipStr]
			lastTS := r.cooldown[ipStr]
			if inPend || (lastTS > 0 && now-lastTS < cripReportCooldownSec) {
				r.mu.Unlock()
				continue
			}
			if len(r.pending) >= cripReportQueueCap {
				r.mu.Unlock()
				r.statDropped.Add(1)
				continue
			}
			r.pending = append(r.pending, cripReportItem{IP: ipStr, Sig: sig, TS: ts})
			r.pendingIPs[ipStr] = struct{}{}
			r.cooldown[ipStr] = now
			r.mu.Unlock()
		default:
			return
		}
	}
}

func (r *CRIPCReporter) pruneLocked(now int64) {
	// 清理超 5h 未发送的过期队列项
	keep := r.pending[:0]
	for _, it := range r.pending {
		if now-it.TS <= cripReportEventMaxAgeSec && it.TS <= now+600 {
			keep = append(keep, it)
		}
	}
	r.pending = keep
	r.rebuildPendingIndexLocked()

	// 修剪滑动窗口发送时间记录
	st := r.sendTimes[:0]
	for _, t := range r.sendTimes {
		if now-t < 3600 {
			st = append(st, t)
		}
	}
	r.sendTimes = st

	// 修剪冷却表（仅保留 24h 内）
	for ip, t := range r.cooldown {
		if now-t >= cripReportCooldownSec {
			delete(r.cooldown, ip)
		}
	}
}

func (r *CRIPCReporter) Trigger() {
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

func (r *CRIPCReporter) Run(a *App) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	persistTick := time.NewTicker(15 * time.Second)
	defer persistTick.Stop()
	flushTick := time.NewTicker(5 * time.Second)
	defer flushTick.Stop()
	var lastSendAttempt time.Time
	for {
		select {
		case <-tick.C:
			r.drainInbox(a, 300)
		case <-persistTick.C:
			r.mu.Lock()
			r.pruneLocked(r.nowFn())
			r.persistLocked()
			r.mu.Unlock()
		case <-flushTick.C:
			r.flushTickOnce(a, &lastSendAttempt, false)
		case <-r.trigger:
			r.flushTickOnce(a, &lastSendAttempt, true)
		}
	}
}

func (r *CRIPCReporter) flushTickOnce(a *App, lastSendAttempt *time.Time, force bool) {
	r.drainInbox(a, 400)
	cfg := a.getConfig().CRIPC
	if err := cfg.normalize(); err != nil {
		return
	}
	if !cfg.ReportEnabled {
		return
	}
	now := r.nowFn()
	if !force && lastSendAttempt != nil && !lastSendAttempt.IsZero() && now-lastSendAttempt.Unix() < int64(cfg.ReportIntervalSec) {
		return
	}
	r.mu.Lock()
	r.pruneLocked(now)
	if now < r.backoffUntil || len(r.pending) == 0 {
		r.mu.Unlock()
		return
	}
	in10m := 0
	for _, t := range r.sendTimes {
		if now-t < 600 {
			in10m++
		}
	}
	allow10m := cripReportMaxPer10Min - in10m
	allow1h := cripReportMaxPerHour - len(r.sendTimes)
	batchN := cripReportBatchMax
	if allow10m < batchN {
		batchN = allow10m
	}
	if allow1h < batchN {
		batchN = allow1h
	}
	if batchN > len(r.pending) {
		batchN = len(r.pending)
	}
	if batchN <= 0 {
		r.mu.Unlock()
		return
	}
	batch := append([]cripReportItem(nil), r.pending[:batchN]...)
	nodeID, secret := r.nodeID, r.nodeSecret
	r.mu.Unlock()
	if lastSendAttempt != nil {
		*lastSendAttempt = time.Unix(now, 0)
	}

	code, respBody, err := r.postJSON(cfg.ReportURL+"/api/report", map[string]interface{}{
		"node_id": nodeID, "node_secret": secret, "reports": batch,
	}, 25*time.Second)
	now = r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil && code == 202 {
		// 出队已发送项
		sentN := len(batch)
		r.pending = append([]cripReportItem(nil), r.pending[sentN:]...)
		r.rebuildPendingIndexLocked()
		for i := 0; i < sentN; i++ {
			r.sendTimes = append(r.sendTimes, now)
			r.history = append(r.history, cripReportHistoryItem{
				IP: batch[i].IP, Sig: batch[i].Sig, TS: batch[i].TS, SentAt: now, Revoked: false,
			})
		}
		if len(r.history) > cripReportHistoryCap {
			r.history = r.history[len(r.history)-cripReportHistoryCap:]
		}
		r.lastSentAt = now
		r.lastBatchNum = sentN
		r.lastError = ""
		r.failCount = 0
		r.backoffUntil = 0
		r.statSent.Add(int64(sentN))
		r.persistLocked()
		return
	}
	r.failCount++
	backoffSec := 120
	if r.failCount > 1 {
		backoffSec = 120 * r.failCount
		if backoffSec > 900 {
			backoffSec = 900
		}
	}
	if code == 429 {
		var rj struct {
			RetryAfter int `json:"retry_after"`
			Error      string `json:"error"`
		}
		_ = json.Unmarshal(respBody, &rj)
		if rj.RetryAfter > backoffSec {
			backoffSec = rj.RetryAfter
		}
		if backoffSec > 3600 {
			backoffSec = 3600
		}
		r.lastError = fmt.Sprintf("CRIPC 服务端限速/熔断 (%s)，已自动退避 %d 秒", rj.Error, backoffSec)
	} else if err != nil {
		r.lastError = "上报请求失败: " + err.Error()
	} else {
		msg := strings.TrimSpace(string(respBody))
		if len(msg) > 160 {
			msg = msg[:160]
		}
		r.lastError = fmt.Sprintf("上报接口返回 HTTP %d: %s", code, msg)
	}
	r.backoffUntil = now + int64(backoffSec)
}

func (r *CRIPCReporter) postJSON(url string, payload interface{}, timeout time.Duration) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "KWAF-CRIPC/"+KWAFDVersion)
	client := r.httpClient
	if timeout < 30*time.Second {
		c2 := *client
		c2.Timeout = timeout
		client = &c2
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, rb, nil
}

func (r *CRIPCReporter) queryRemoteStatus(cfg CRIPCConfig) map[string]interface{} {
	r.mu.Lock()
	nodeID, secret := r.nodeID, r.nodeSecret
	r.mu.Unlock()
	code, body, err := r.postJSON(strings.TrimRight(cfg.ReportURL, "/")+"/api/report/status", map[string]interface{}{
		"node_id": nodeID, "node_secret": secret,
	}, 8*time.Second)
	if err != nil || code != 200 {
		return map[string]interface{}{"ok": false, "error": "查询服务端节点状态失败 (HTTP " + strconv.Itoa(code) + ")"}
	}
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return map[string]interface{}{"ok": false, "error": "服务端状态响应解析失败"}
	}
	return out
}

// Revoke 撤销本节点在服务端未过期的全部上报贡献，并清空本地待发送队列与未过期标记。
func (r *CRIPCReporter) Revoke(a *App) map[string]interface{} {
	cfg := a.getConfig().CRIPC
	if err := cfg.normalize(); err != nil {
		return map[string]interface{}{"ok": false, "error": err.Error()}
	}
	r.mu.Lock()
	nodeID, secret := r.nodeID, r.nodeSecret
	pendingBefore := len(r.pending)
	r.mu.Unlock()

	code, body, err := r.postJSON(strings.TrimRight(cfg.ReportURL, "/")+"/api/report/revoke", map[string]interface{}{
		"node_id": nodeID, "node_secret": secret,
	}, 20*time.Second)
	serverOK := err == nil && code == 200
	serverMsg := ""
	serverRevoked := 0
	if len(body) > 0 {
		var sr struct {
			OK      bool   `json:"ok"`
			Revoked int    `json:"revoked"`
			Msg     string `json:"msg"`
			Error   string `json:"error"`
		}
		if json.Unmarshal(body, &sr) == nil {
			if sr.Msg != "" {
				serverMsg = sr.Msg
			} else {
				serverMsg = sr.Error
			}
			if sr.OK {
				serverOK = true
			}
			serverRevoked = sr.Revoked
		}
	}
	if err != nil {
		serverMsg = "无法连接 CRIPC 服务端执行撤销: " + err.Error()
	}

	r.mu.Lock()
	r.pending = nil
	r.pendingIPs = make(map[string]struct{})
	r.cooldown = make(map[string]int64)
	for i := range r.history {
		r.history[i].Revoked = true
	}
	r.backoffUntil = 0
	r.failCount = 0
	if serverOK {
		r.lastError = ""
	}
	r.statRevoked.Add(int64(serverRevoked))
	r.persistLocked()
	r.mu.Unlock()

	msg := serverMsg
	if msg == "" {
		msg = fmt.Sprintf("已清空本地 %d 条待发送上报", pendingBefore)
	}
	if !serverOK {
		msg += "（注意：远端撤销未完成，可稍后重试退出撤销）"
	}
	return map[string]interface{}{
		"ok": true, "server_ok": serverOK, "server_revoked": serverRevoked,
		"local_pending_cleared": pendingBefore, "msg": msg,
	}
}

func (r *CRIPCReporter) Status(a *App, remote bool) map[string]interface{} {
	cfg := a.getConfig().CRIPC
	_ = cfg.normalize()
	r.mu.Lock()
	pendPreview := make([]cripReportItem, 0, 50)
	for i, it := range r.pending {
		if i >= 50 {
			break
		}
		pendPreview = append(pendPreview, it)
	}
	hist := make([]cripReportHistoryItem, 0, len(r.history))
	for i := len(r.history) - 1; i >= 0; i-- {
		hist = append(hist, r.history[i])
		if len(hist) >= 100 {
			break
		}
	}
	pendCount := len(r.pending)
	backoffUntil := r.backoffUntil
	lastErr := r.lastError
	lastSentAt := r.lastSentAt
	lastBatchNum := r.lastBatchNum
	nodeID := r.nodeID
	r.mu.Unlock()

	state := "disabled"
	if cfg.ReportEnabled {
		state = "running"
		if lastErr != "" {
			state = "retrying"
		}
	}
	now := r.nowFn()
	out := map[string]interface{}{
		"ok":                  true,
		"enabled":             cfg.ReportEnabled,
		"state":               state,
		"report_url":          cfg.ReportURL,
		"report_interval_sec": cfg.ReportIntervalSec,
		"node_id":             nodeID,
		"pending_count":       pendCount,
		"pending_preview":     pendPreview,
		"history":             hist,
		"last_sent_at":        lastSentAt,
		"last_batch_num":      lastBatchNum,
		"last_error":          lastErr,
		"backoff_remaining":   maxInt64(0, backoffUntil-now),
		"local_max_per_hour":  cripReportMaxPerHour,
		"local_max_per_10m":   cripReportMaxPer10Min,
		"ingested_total":      r.statIngested.Load(),
		"filtered_total":      r.statFiltered.Load(),
		"dropped_total":       r.statDropped.Load(),
		"sent_total":          r.statSent.Load(),
		"revoked_total":       r.statRevoked.Load(),
	}
	if remote {
		out["server"] = r.queryRemoteStatus(cfg)
	}
	return out
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
