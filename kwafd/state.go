package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type BanEntry struct {
	IP        string `json:"ip"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	Loc       string `json:"loc,omitempty"`
	Reason    string `json:"reason"`
	Type      string `json:"type"`
	Hits      int64  `json:"hits"`
}

type BanManager struct {
	mu    sync.RWMutex
	items map[string]*BanEntry
	path  string
}

func NewBanManager(path string) *BanManager {
	bm := &BanManager{items: map[string]*BanEntry{}, path: path}
	bm.load()
	return bm
}

func (bm *BanManager) load() {
	b, err := os.ReadFile(bm.path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &bm.items)
	if bm.items == nil {
		bm.items = map[string]*BanEntry{}
	}
}

func (bm *BanManager) saveLocked() {
	snapshot := make(map[string]*BanEntry, len(bm.items))
	for k, e := range bm.items {
		if e == nil {
			continue
		}
		cp := *e
		cp.Hits = atomic.LoadInt64(&e.Hits)
		snapshot[k] = &cp
	}
	_ = saveJSONAtomic(bm.path, snapshot, 0600)
}

func (bm *BanManager) Add(ip string, durSec int, reason, typ string) *BanEntry {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return nil
	}
	now := time.Now().Unix()
	exp := int64(0)
	if durSec > 0 {
		exp = now + int64(durSec)
	}
	bm.mu.Lock()
	defer bm.mu.Unlock()
	e, exists := bm.items[ip]
	if !exists || e == nil {
		e = &BanEntry{IP: ip, CreatedAt: now, ExpiresAt: exp}
		bm.items[ip] = e
	} else {
		if e.ExpiresAt != 0 && now >= e.ExpiresAt {
			e.ExpiresAt = exp
		} else if e.ExpiresAt == 0 && exp != 0 {
		} else if exp == 0 || exp > e.ExpiresAt {
			e.ExpiresAt = exp
		}
	}
	e.Reason = reason
	e.Type = typ
	bm.saveLocked()
	return e
}

func (bm *BanManager) CheckAndHit(ip string) (*BanEntry, bool) {
	bm.mu.RLock()
	e, ok := bm.items[ip]
	if !ok {
		bm.mu.RUnlock()
		return nil, false
	}
	now := time.Now().Unix()
	if e.ExpiresAt != 0 && now >= e.ExpiresAt {
		bm.mu.RUnlock()
		bm.mu.Lock()
		if cur, still := bm.items[ip]; still && cur == e {
			delete(bm.items, ip)
			bm.saveLocked()
		}
		bm.mu.Unlock()
		return nil, false
	}
	hits := atomic.AddInt64(&e.Hits, 1)
	cp := *e
	cp.Hits = hits
	bm.mu.RUnlock()
	return &cp, true
}

func (bm *BanManager) Remove(ip string) bool {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if _, ok := bm.items[ip]; !ok {
		return false
	}
	delete(bm.items, ip)
	bm.saveLocked()
	return true
}

func (bm *BanManager) RemoveByType(mode string) int {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	removed := 0
	for ip, e := range bm.items {
		if mode == "all" || e.Type != "manual" {
			delete(bm.items, ip)
			removed++
		}
	}
	if removed > 0 {
		bm.saveLocked()
	}
	return removed
}

func (bm *BanManager) ClearExpired() int {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	now := time.Now().Unix()
	removed := 0
	for ip, e := range bm.items {
		if e.ExpiresAt != 0 && now >= e.ExpiresAt {
			delete(bm.items, ip)
			removed++
		}
	}
	if removed > 0 {
		bm.saveLocked()
	}
	return removed
}

func (bm *BanManager) List() []*BanEntry {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	now := time.Now().Unix()
	out := make([]*BanEntry, 0, len(bm.items))
	changed := false
	for ip, e := range bm.items {
		if e.ExpiresAt != 0 && now >= e.ExpiresAt {
			delete(bm.items, ip)
			changed = true
			continue
		}
		cp := *e
		cp.Hits = atomic.LoadInt64(&e.Hits)
		out = append(out, &cp)
	}
	if changed {
		bm.saveLocked()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExpiresAt == 0 {
			return true
		}
		if out[j].ExpiresAt == 0 {
			return false
		}
		return out[i].ExpiresAt < out[j].ExpiresAt
	})
	return out
}

type tokenBucket struct {
	tokens  float64
	last    float64
	lastHit int64
}

const lockShardCount = 64

type rateShard struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

type RateLimiter struct {
	shards [lockShardCount]rateShard
}

func fnvShard(key string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return h & (lockShardCount - 1)
}

func NewRateLimiter() *RateLimiter {
	rl := &RateLimiter{}
	for i := range rl.shards {
		rl.shards[i].buckets = map[string]*tokenBucket{}
	}
	return rl
}

func (rl *RateLimiter) Allow(key string, maxPerWindow, windowSec int) (bool, int) {
	return rl.AllowWeighted(key, 1, maxPerWindow, windowSec)
}

// AllowWeighted 以 weight 倍令牌消耗扣减桶内令牌（用于 CRIPC scanner 标签的 CC 收紧加权）。
func (rl *RateLimiter) AllowWeighted(key string, weight, maxPerWindow, windowSec int) (bool, int) {
	if weight < 1 {
		weight = 1
	}
	if weight > 100 {
		weight = 100
	}
	if windowSec <= 0 {
		windowSec = 1
	}
	if maxPerWindow < 1 {
		maxPerWindow = 1
	}
	now := float64(time.Now().UnixNano()) / 1e9
	ratePerSec := float64(maxPerWindow) / float64(windowSec)
	burst := float64(maxPerWindow)
	if burst < 1 {
		burst = 1
	}
	sh := &rl.shards[fnvShard(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	b, ok := sh.buckets[key]
	if !ok {
		b = &tokenBucket{tokens: burst, last: now, lastHit: int64(now)}
		sh.buckets[key] = b
	}
	elapsed := now - b.last
	if elapsed > 0 {
		b.tokens += elapsed * ratePerSec
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	b.lastHit = int64(now)
	cost := float64(weight)
	if b.tokens >= cost {
		b.tokens -= cost
		return true, 0
	}
	need := (cost - b.tokens) / ratePerSec
	retry := int(need) + 1
	return false, retry
}

func (rl *RateLimiter) Cleanup() {
	now := time.Now().Unix()
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		for k, b := range sh.buckets {
			if now-b.lastHit > 900 {
				delete(sh.buckets, k)
			}
		}
		sh.mu.Unlock()
	}
}

type bruteShard struct {
	mu      sync.Mutex
	attempt map[string][]int64
}

type BruteTracker struct {
	shards [lockShardCount]bruteShard
}

func NewBruteTracker() *BruteTracker {
	bt := &BruteTracker{}
	for i := range bt.shards {
		bt.shards[i].attempt = map[string][]int64{}
	}
	return bt
}

func (bt *BruteTracker) Reset(key string) {
	sh := &bt.shards[fnvShard(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	delete(sh.attempt, key)
}

func (bt *BruteTracker) Record(key string, windowSec int) int {
	now := time.Now().Unix()
	cutoff := now - int64(windowSec)
	sh := &bt.shards[fnvShard(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	arr := sh.attempt[key]
	keep := arr[:0]
	for _, t := range arr {
		if t >= cutoff {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	sh.attempt[key] = keep
	return len(keep)
}

func (bt *BruteTracker) Cleanup() {
	cutoff := time.Now().Unix() - 3600
	for i := range bt.shards {
		sh := &bt.shards[i]
		sh.mu.Lock()
		for k, arr := range sh.attempt {
			keep := arr[:0]
			for _, t := range arr {
				if t >= cutoff {
					keep = append(keep, t)
				}
			}
			if len(keep) == 0 {
				delete(sh.attempt, k)
			} else {
				sh.attempt[k] = keep
			}
		}
		sh.mu.Unlock()
	}
}

type SecurityEvent struct {
	ID          int64   `json:"id"`
	Time        string  `json:"time"`
	Unix        int64   `json:"unix"`
	IP          string  `json:"ip"`
	Host        string  `json:"host"`
	Method      string  `json:"method"`
	URI         string  `json:"uri"`
	Category    string  `json:"category"`
	Action      string  `json:"action"`
	Mode        string  `json:"mode"`
	RuleID      int     `json:"rule_id"`
	RuleMsg     string  `json:"rule_msg"`
	RuleMsgCN   string  `json:"rule_msg_cn,omitempty"`
	RuleIDs     []int   `json:"rule_ids"`
	UserAgent   string  `json:"user_agent"`
	Detail      string  `json:"detail,omitempty"`
	LocLabel    string  `json:"loc_label,omitempty"`
	Country     string  `json:"country,omitempty"`
	CountryCode string  `json:"country_code,omitempty"`
	Lat         float64 `json:"lat,omitempty"`
	Lon         float64 `json:"lon,omitempty"`
}

type StatsSnapshot struct {
	TotalReq   int64          `json:"total_req"`
	Allowed    int64          `json:"allowed"`
	Observed   int64          `json:"observed"`
	Blocked    int64          `json:"blocked"`
	Rate429    int64          `json:"rate_429"`
	Bans       int64          `json:"bans"`
	BruteBans  int64          `json:"brute_bans"`
	TopIPs     map[string]int `json:"top_ips"`
	TopRules   map[int]int    `json:"top_rules"`
	TopRegions map[string]int `json:"top_regions,omitempty"`
	TopURIs    map[string]int `json:"top_uris,omitempty"`
	TopHosts   map[string]int `json:"top_hosts,omitempty"`
	Hourly     map[string]int `json:"hourly"`
}

type EventLog struct {
	mu        sync.Mutex
	ring      []SecurityEvent
	head      int
	count     int
	cap       int
	nextID    int64
	st        StatsSnapshot
	path      string
	statPath  string
	geo       *GeoLocator
	writeCh   chan SecurityEvent
	closeCh   chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
	hookMu    sync.RWMutex
	reportHook func(SecurityEvent)

	secCur int64
	secReq [120]int64
	secBlk [120]int64
	secObs [120]int64
}

const eventCap = 5000

func NewEventLog(logDir, dataDir string) *EventLog {
	el := &EventLog{
		ring: make([]SecurityEvent, eventCap),
		cap:  eventCap,
		st: StatsSnapshot{
			TopIPs:     map[string]int{},
			TopRules:   map[int]int{},
			TopRegions: map[string]int{},
			TopURIs:    map[string]int{},
			TopHosts:   map[string]int{},
			Hourly:     map[string]int{},
		},
		path:     filepath.Join(logDir, "events.jsonl"),
		statPath: filepath.Join(dataDir, "stats.json"),
		writeCh:  make(chan SecurityEvent, 1024),
		closeCh:  make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	el.loadStats()
	el.loadRecent()
	el.SaveStats()
	go el.writeLoop()
	return el
}

func (el *EventLog) writeLoop() {
	defer close(el.doneCh)
	batch := make([]SecurityEvent, 0, 100)
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		el.writeBatch(batch)
		batch = batch[:0]
	}
	for {
		select {
		case ev := <-el.writeCh:
			batch = append(batch, ev)
			if len(batch) >= 100 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-el.closeCh:
			for {
				select {
				case ev := <-el.writeCh:
					batch = append(batch, ev)
					if len(batch) >= 100 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (el *EventLog) Close() {
	el.closeOnce.Do(func() {
		close(el.closeCh)
	})
	<-el.doneCh
	el.SaveStats()
}

func (el *EventLog) loadRecent() {
	b, err := os.ReadFile(el.path)
	if err != nil || len(b) == 0 {
		return
	}
	if len(b) > 8*1024*1024 {
		b = b[len(b)-8*1024*1024:]
		if idx := bytes.IndexByte(b, '\n'); idx >= 0 {
			b = b[idx+1:]
		}
	}
	lines := bytes.Split(b, []byte{'\n'})
	events := make([]SecurityEvent, 0, len(lines))
	parsedCount := 0
	dropped := 0
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var ev SecurityEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		parsedCount++
		if !sanitizeLoadedEvent(&ev) {
			dropped++
			if ev.Action == "observe" || ev.Action == "log" {
				if el.st.Observed > 0 {
					el.st.Observed--
				}
			}
			continue
		}
		events = append(events, ev)
	}
	if len(events) > el.cap {
		events = events[len(events)-el.cap:]
	}
	for i, ev := range events {
		el.ring[i] = ev
		if ev.ID > el.nextID {
			el.nextID = ev.ID
		}
	}
	el.head = len(events) % el.cap
	el.count = len(events)

	el.st.TopIPs = map[string]int{}
	el.st.TopRules = map[int]int{}
	el.st.TopRegions = map[string]int{}
	el.st.TopURIs = map[string]int{}
	el.st.TopHosts = map[string]int{}
	for _, ev := range events {
		if !isLoopbackIP(ev.IP) && ev.IP != "" {
			el.st.TopIPs[ev.IP]++
		}
		for _, id := range countedRuleIDs(ev) {
			el.st.TopRules[id]++
		}
		el.bumpDimMapsLocked(ev)
	}

	if dropped > 0 || len(events) != parsedCount {
		var buf bytes.Buffer
		for _, ev := range events {
			bb, err := json.Marshal(ev)
			if err == nil {
				buf.Write(bb)
				buf.WriteByte('\n')
			}
		}
		tmp := el.path + ".tmp"
		if err := os.WriteFile(tmp, buf.Bytes(), 0640); err == nil {
			_ = os.Rename(tmp, el.path)
		}
	}
}

func sanitizeLoadedEvent(ev *SecurityEvent) bool {
	if isLoopbackIP(ev.IP) {
		return false
	}
	validIDs := []int{}
	for _, id := range ev.RuleIDs {
		if !isNoiseRuleID(id) {
			validIDs = append(validIDs, id)
		}
	}
	if isNoiseRuleID(ev.RuleID) {
		if ev.Action == "log" || len(validIDs) == 0 {
			if ev.Action == "log" || ev.Action == "observe" || ev.RuleMsg == "" {
				return false
			}
		}
		if len(validIDs) > 0 {
			ev.RuleID = validIDs[0]
		}
	}
	ev.RuleIDs = validIDs
	if ev.Action == "log" && ev.RuleID == 0 && len(validIDs) == 0 {
		return false
	}
	enrichEvent(ev)
	return true
}

func enrichEvent(ev *SecurityEvent) {
	if ev.RuleMsg == "" && ev.RuleID > 0 {
		ev.RuleMsg = shortRuleMsgFallback(ev.RuleID)
	}
	ev.RuleMsgCN = localizeRuleMsg(ev.RuleID, ev.RuleMsg)
	if strings.Contains(ev.RuleMsg, "Anomaly Score") || strings.HasPrefix(ev.RuleMsgCN, "入站异常评分超限") {
		for _, id := range ev.RuleIDs {
			if id == ev.RuleID || isNoiseRuleID(id) || id/1000 == 949 || id/1000 == 959 {
				continue
			}
			sub := localizeRuleMsg(id, "")
			if sub != "" {
				ev.RuleMsgCN = sub
				break
			}
		}
	}
}

func countedRuleIDs(ev SecurityEvent) []int {
	out := make([]int, 0, len(ev.RuleIDs)+1)
	seen := map[int]bool{}
	add := func(id int) {
		if id <= 0 || isNoiseRuleID(id) || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	add(ev.RuleID)
	for _, id := range ev.RuleIDs {
		add(id)
	}
	return out
}

func (el *EventLog) loadStats() {
	b, err := os.ReadFile(el.statPath)
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &el.st)
	if el.st.TopIPs == nil {
		el.st.TopIPs = map[string]int{}
	}
	if el.st.TopRules == nil {
		el.st.TopRules = map[int]int{}
	}
	if el.st.Hourly == nil {
		el.st.Hourly = map[string]int{}
	}
	if el.st.TopRegions == nil {
		el.st.TopRegions = map[string]int{}
	}
	if el.st.TopURIs == nil {
		el.st.TopURIs = map[string]int{}
	}
	if el.st.TopHosts == nil {
		el.st.TopHosts = map[string]int{}
	}
}

func (el *EventLog) SetGeo(g *GeoLocator) {
	el.geo = g
	el.mu.Lock()
	defer el.mu.Unlock()
	for i := 0; i < el.count; i++ {
		idx := (el.head - el.count + i + el.cap) % el.cap
		el.fillGeoLocked(&el.ring[idx])
	}
	el.st.TopRegions = map[string]int{}
	el.st.TopURIs = map[string]int{}
	el.st.TopHosts = map[string]int{}
	for i := 0; i < el.count; i++ {
		idx := (el.head - el.count + i + el.cap) % el.cap
		el.bumpDimMapsLocked(el.ring[idx])
	}
}

func (el *EventLog) fillGeo(ev *SecurityEvent) {
	el.mu.Lock()
	el.fillGeoLocked(ev)
	el.mu.Unlock()
}

func (el *EventLog) fillGeoLocked(ev *SecurityEvent) {
	if el.geo == nil || ev.IP == "" || ev.LocLabel != "" {
		return
	}
	gi := el.geo.Lookup(ev.IP)
	ev.LocLabel = gi.Label
	ev.Country = gi.Country
	ev.CountryCode = gi.CountryCode
	ev.Lat = gi.Lat
	ev.Lon = gi.Lon
}

func isSecurityDimEvent(cat string) bool {
	switch cat {
	case "web", "cc", "brute", "scanner", "geo", "autoban", "honeypot", "honey_cred", "botguard", "upload", "param_profile", "resp_guard":
		return true
	}
	return false
}

func (el *EventLog) bumpDimMapsLocked(ev SecurityEvent) {
	if !isSecurityDimEvent(ev.Category) {
		return
	}
	if ev.Country != "" && ev.CountryCode != "" {
		el.st.TopRegions[ev.CountryCode+"|"+ev.Country]++
	}
	if len(el.st.TopURIs) < 800 || el.st.TopURIs[ev.URI] > 0 {
		u := ev.URI
		if idx := strings.IndexByte(u, '?'); idx >= 0 {
			u = u[:idx]
		}
		u = ev.Host + u
		el.st.TopURIs[u]++
	}
	if ev.Host != "" {
		el.st.TopHosts[ev.Host]++
	}
}

func (el *EventLog) bumpSecRing(req, blk, obs int64) {
	now := time.Now().Unix()
	if el.secCur == 0 {
		el.secCur = now
	}
	if now > el.secCur {
		diff := now - el.secCur
		if diff >= 120 {
			for i := range el.secReq {
				el.secReq[i], el.secBlk[i], el.secObs[i] = 0, 0, 0
			}
		} else {
			for s := el.secCur + 1; s <= now; s++ {
				idx := s % 120
				el.secReq[idx], el.secBlk[idx], el.secObs[idx] = 0, 0, 0
			}
		}
		el.secCur = now
	} else if now < el.secCur {
		return
	}
	idx := now % 120
	el.secReq[idx] += req
	el.secBlk[idx] += blk
	el.secObs[idx] += obs
}

func (el *EventLog) SaveStats() {
	el.mu.Lock()
	defer el.mu.Unlock()
	_ = saveJSONAtomic(el.statPath, el.st, 0640)
}

func (el *EventLog) IncTotal() {
	el.mu.Lock()
	el.st.TotalReq++
	el.bumpSecRing(1, 0, 0)
	el.mu.Unlock()
}

func (el *EventLog) AddBanStat() {
	el.mu.Lock()
	el.st.Bans++
	el.mu.Unlock()
}

func (el *EventLog) IncAllowed() {
	el.mu.Lock()
	el.st.Allowed++
	el.mu.Unlock()
}

func (el *EventLog) Add(ev SecurityEvent) {
	now := time.Now()
	ev.Unix = now.Unix()
	ev.Time = now.Format("2006-01-02 15:04:05")
	if len(ev.URI) > 300 {
		ev.URI = ev.URI[:300]
	}
	if len(ev.UserAgent) > 200 {
		ev.UserAgent = ev.UserAgent[:200]
	}
	if ev.LocLabel == "" {
		el.fillGeo(&ev)
	}
	enrichEvent(&ev)
	el.mu.Lock()
	ev.ID = el.nextID + 1
	el.nextID++
	el.ring[el.head] = ev
	el.head = (el.head + 1) % el.cap
	if el.count < el.cap {
		el.count++
	}
	switch ev.Action {
	case "observe", "log":
		el.st.Observed++
		el.bumpSecRing(0, 0, 1)
	case "403":
		el.st.Blocked++
		el.bumpSecRing(0, 1, 0)
	case "429":
		el.st.Rate429++
		el.bumpSecRing(0, 1, 0)
	case "ban":
		el.st.Blocked++
		el.bumpSecRing(0, 1, 0)
		if ev.Category == "brute" {
			el.st.BruteBans++
		}
	}
	if isSecurityDimEvent(ev.Category) {
		el.bumpDimMapsLocked(ev)
	}
	if ev.Category != "allow" && !isLoopbackIP(ev.IP) && ev.IP != "" {
		el.st.TopIPs[ev.IP]++
	}
	for _, id := range countedRuleIDs(ev) {
		el.st.TopRules[id]++
	}
	hk := now.Format("2006-01-02 15")
	el.st.Hourly[hk]++
	el.mu.Unlock()

	el.hookMu.RLock()
	hook := el.reportHook
	el.hookMu.RUnlock()
	if hook != nil {
		hook(ev)
	}

	select {
	case el.writeCh <- ev:
	default:
		el.writeBatch([]SecurityEvent{ev})
	}
}

func (el *EventLog) SetReportHook(fn func(SecurityEvent)) {
	el.hookMu.Lock()
	el.reportHook = fn
	el.hookMu.Unlock()
}

func (el *EventLog) writeBatch(batch []SecurityEvent) {
	f, err := os.OpenFile(el.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return
	}
	var buf bytes.Buffer
	for _, ev := range batch {
		b, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if buf.Len() > 0 {
		_, _ = f.Write(buf.Bytes())
	}
	_ = f.Close()
	if st, err := os.Stat(el.path); err == nil && st.Size() > 20*1024*1024 {
		_ = os.Rename(el.path, el.path+".1")
	}
}

func (el *EventLog) Query(limit int, ip, action, category string, kwOpt ...string) []SecurityEvent {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	kw := ""
	if len(kwOpt) > 0 {
		kw = strings.ToLower(strings.TrimSpace(kwOpt[0]))
	}
	el.mu.Lock()
	defer el.mu.Unlock()
	out := make([]SecurityEvent, 0, limit)
	for i := 0; i < el.count && len(out) < limit; i++ {
		idx := (el.head - 1 - i + el.cap) % el.cap
		ev := el.ring[idx]
		if ip != "" && ev.IP != ip {
			continue
		}
		if action != "" && ev.Action != action {
			continue
		}
		if category != "" && ev.Category != category {
			continue
		}
		if kw != "" {
			hay := strings.ToLower(ev.IP + " " + ev.Host + " " + ev.URI + " " + ev.RuleMsgCN + " " + ev.RuleMsg + " " + ev.UserAgent + " " + ev.LocLabel)
			if !strings.Contains(hay, kw) {
				continue
			}
		}
		enrichEvent(&ev)
		if ev.LocLabel == "" && el.geo != nil {
			gi := el.geo.Lookup(ev.IP)
			ev.LocLabel = gi.Label
			ev.Country = gi.Country
			ev.CountryCode = gi.CountryCode
			ev.Lat = gi.Lat
			ev.Lon = gi.Lon
		}
		out = append(out, ev)
	}
	return out
}

type KVCount struct {
	Key     string  `json:"key"`
	Count   int     `json:"count"`
	Loc     string  `json:"loc,omitempty"`
	Short   string  `json:"short,omitempty"`
	CC      string  `json:"cc,omitempty"`
	Country string  `json:"country,omitempty"`
	Lat     float64 `json:"lat,omitempty"`
	Lon     float64 `json:"lon,omitempty"`
}

type RuleCount struct {
	RuleID int    `json:"rule_id"`
	Count  int    `json:"count"`
	Msg    string `json:"msg"`
	Label  string `json:"label"`
	Desc   string `json:"desc"`
}

func (el *EventLog) Snapshot() map[string]interface{} {
	el.mu.Lock()
	defer el.mu.Unlock()
	ips := make([]KVCount, 0, len(el.st.TopIPs))
	for k, v := range el.st.TopIPs {
		if v <= 0 || k == "" || isLoopbackIP(k) {
			continue
		}
		item := KVCount{Key: k, Count: v}
		if el.geo != nil {
			gi := el.geo.Lookup(k)
			item.Loc = gi.Label
			item.Short = gi.Short
			item.CC = gi.CountryCode
			item.Country = gi.Country
			item.Lat = gi.Lat
			item.Lon = gi.Lon
		}
		ips = append(ips, item)
	}
	sort.Slice(ips, func(i, j int) bool {
		if ips[i].Count != ips[j].Count {
			return ips[i].Count > ips[j].Count
		}
		return ips[i].Key < ips[j].Key
	})
	allIPs := append([]KVCount(nil), ips...)
	if len(allIPs) > 1500 {
		allIPs = allIPs[:1500]
	}
	if len(ips) > 10 {
		ips = ips[:10]
	}
	type RegionCount struct {
		Label string `json:"label"`
		CC    string `json:"cc"`
		Count int    `json:"count"`
	}
	regions := make([]RegionCount, 0, len(el.st.TopRegions))
	for k, v := range el.st.TopRegions {
		if v <= 0 {
			continue
		}
		parts := strings.SplitN(k, "|", 2)
		if len(parts) == 2 {
			regions = append(regions, RegionCount{CC: parts[0], Label: parts[1], Count: v})
		}
	}
	sort.Slice(regions, func(i, j int) bool {
		if regions[i].Count != regions[j].Count {
			return regions[i].Count > regions[j].Count
		}
		return regions[i].CC < regions[j].CC
	})
	if len(regions) > 10 {
		regions = regions[:10]
	}
	topKV := func(m map[string]int) []KVCount {
		out := make([]KVCount, 0, len(m))
		for k, v := range m {
			if v > 0 {
				out = append(out, KVCount{Key: k, Count: v})
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Count != out[j].Count {
				return out[i].Count > out[j].Count
			}
			return out[i].Key < out[j].Key
		})
		if len(out) > 10 {
			out = out[:10]
		}
		return out
	}
	nowSec := time.Now().Unix()
	type RatePoint struct {
		T     string `json:"t"`
		Req   int64  `json:"req"`
		Block int64  `json:"block"`
		Obs   int64  `json:"obs"`
	}
	rateSeries := make([]RatePoint, 0, 60)
	for i := 59; i >= 0; i-- {
		ts := nowSec - int64(i)
		idx := ts % 120
		rp := RatePoint{T: time.Unix(ts, 0).Format("15:04:05")}
		if el.secCur != 0 && ts <= el.secCur && ts > el.secCur-120 {
			rp.Req = el.secReq[idx]
			rp.Block = el.secBlk[idx]
			rp.Obs = el.secObs[idx]
		}
		rateSeries = append(rateSeries, rp)
	}
	rules := make([]RuleCount, 0, len(el.st.TopRules))
	for k, v := range el.st.TopRules {
		if v <= 0 || isNoiseRuleID(k) {
			continue
		}
		meta, _ := getRuleMeta(k)
		msg := meta.Msg
		if msg == "" {
			msg = shortRuleMsgFallback(k)
		}
		label := meta.Label
		if label == "" {
			label = computeRuleLabel(k, nil, msg, meta.CustomName)
		}
		rules = append(rules, RuleCount{RuleID: k, Count: v, Msg: msg, Label: label, Desc: localizeRuleMsg(k, msg)})
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Count != rules[j].Count {
			return rules[i].Count > rules[j].Count
		}
		return rules[i].RuleID < rules[j].RuleID
	})
	if len(rules) > 10 {
		rules = rules[:10]
	}
	hours := make([]map[string]interface{}, 0, 24)
	now := time.Now()
	for i := 23; i >= 0; i-- {
		t := now.Add(time.Duration(-i) * time.Hour)
		hk := t.Format("2006-01-02 15")
		hours = append(hours, map[string]interface{}{
			"hour":  t.Format("15:00"),
			"label": hk,
			"count": el.st.Hourly[hk],
		})
	}
	return map[string]interface{}{
		"total_req":   el.st.TotalReq,
		"allowed":     el.st.Allowed,
		"observed":    el.st.Observed,
		"blocked":     el.st.Blocked,
		"rate_429":    el.st.Rate429,
		"bans":        el.st.Bans,
		"brute_bans":  el.st.BruteBans,
		"top_ips":     ips,
		"all_ips":     allIPs,
		"top_rules":   rules,
		"top_regions": regions,
		"top_uris":    topKV(el.st.TopURIs),
		"top_hosts":   topKV(el.st.TopHosts),
		"rate_series": rateSeries,
		"hourly":      hours,
	}
}

func maskURI(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil {
		if len(rawURI) > 250 {
			return rawURI[:250]
		}
		return rawURI
	}
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "pass") || strings.Contains(lk, "pwd") || strings.Contains(lk, "token") || strings.Contains(lk, "secret") {
			q.Set(k, "***")
		}
	}
	u.RawQuery = q.Encode()
	return u.RequestURI()
}

func extractIP(remoteAddr string) string {
	h, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.Trim(remoteAddr, "[]")
	}
	return h
}

func isLoopbackOrLocal(req *http.Request) bool {
	ip := extractIP(req.RemoteAddr)
	return strings.HasPrefix(ip, "127.") || ip == "::1"
}
