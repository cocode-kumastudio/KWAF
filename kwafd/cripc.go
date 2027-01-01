package main

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	CRIPCOfficialPubKeyHex = "3dcb3800459e733e2164a9fce352d74722e630957239e8a9a20a53beba59f8cc"
	CRIPCOfficialFeedURL   = "https://cripc.kuma2.cn"
	CRIPCGenesisHash       = "0000000000000000000000000000000000000000000000000000000000000000"

	CRIPCRuleWebAttack = 977101
	CRIPCRuleC2        = 977102
	CRIPCRuleDropCIDR  = 977103
)

var (
	CRIPCCategories       = []string{"webattack", "c2", "scanner", "drop-cidr", "tor-exit"}
	ErrCRIpcSyncBusy      = errors.New("CRIPC 已有同步任务正在执行，请稍候")
	errCRIpcResetRequired = errors.New("CRIPC 增量窗口不足需要全量快照")
)

type CRIPCConfig struct {
	Enabled           bool     `json:"enabled"`
	Profile           string   `json:"profile"` // balanced / strict / observe
	Categories        []string `json:"categories"`
	FeedURL           string   `json:"feed_url"`
	SyncIntervalSec   int      `json:"sync_interval_sec"`
	PubKeyHex         string   `json:"pubkey_hex,omitempty"`
	ReportEnabled     bool     `json:"report_enabled"` // Opt-in 社区共享计划，默认关闭
	ReportURL         string   `json:"report_url"`
	ReportIntervalSec int      `json:"report_interval_sec"`
}

func DefaultCRIPCConfig() CRIPCConfig {
	return CRIPCConfig{
		Enabled:           false,
		Profile:           "balanced",
		Categories:        []string{"webattack", "c2", "drop-cidr", "scanner"},
		FeedURL:           CRIPCOfficialFeedURL,
		SyncIntervalSec:   90,
		PubKeyHex:         CRIPCOfficialPubKeyHex,
		ReportEnabled:     false,
		ReportURL:         CRIPCOfficialFeedURL,
		ReportIntervalSec: 120,
	}
}

func (c *CRIPCConfig) normalize() error {
	if c.Profile == "" {
		c.Profile = "balanced"
	}
	if c.Profile != "balanced" && c.Profile != "strict" && c.Profile != "observe" {
		return fmt.Errorf("CRIPC 档位仅支持 balanced / strict / observe")
	}
	if c.FeedURL == "" {
		c.FeedURL = CRIPCOfficialFeedURL
	}
	c.FeedURL = strings.TrimRight(strings.TrimSpace(c.FeedURL), "/")
	if !strings.HasPrefix(c.FeedURL, "https://") && !strings.HasPrefix(c.FeedURL, "http://") {
		return fmt.Errorf("CRIPC 情报源地址必须以 http:// 或 https:// 开头")
	}
	if c.SyncIntervalSec <= 0 {
		c.SyncIntervalSec = 90
	}
	if c.SyncIntervalSec < 60 {
		c.SyncIntervalSec = 60
	}
	if c.SyncIntervalSec > 86400 {
		c.SyncIntervalSec = 86400
	}
	if c.Categories == nil {
		c.Categories = []string{"webattack", "c2", "drop-cidr", "scanner"}
	}
	validCat := map[string]bool{}
	for _, cat := range CRIPCCategories {
		validCat[cat] = true
	}
	seen := map[string]bool{}
	cleanCats := make([]string, 0, len(c.Categories))
	for _, cat := range c.Categories {
		if !validCat[cat] || seen[cat] {
			continue
		}
		seen[cat] = true
		cleanCats = append(cleanCats, cat)
	}
	c.Categories = cleanCats
	if strings.TrimSpace(c.PubKeyHex) == "" {
		c.PubKeyHex = CRIPCOfficialPubKeyHex
	}
	c.PubKeyHex = strings.ToLower(strings.TrimSpace(c.PubKeyHex))
	rawPub, err := hex.DecodeString(c.PubKeyHex)
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return fmt.Errorf("CRIPC 公钥格式无效（应为 32 字节 Ed25519 公钥 hex）")
	}
	if strings.TrimSpace(c.ReportURL) == "" {
		c.ReportURL = c.FeedURL
	}
	c.ReportURL = strings.TrimRight(strings.TrimSpace(c.ReportURL), "/")
	if !strings.HasPrefix(c.ReportURL, "https://") && !strings.HasPrefix(c.ReportURL, "http://") {
		return fmt.Errorf("CRIPC 社区上报地址必须以 http:// 或 https:// 开头")
	}
	if c.ReportIntervalSec <= 0 {
		c.ReportIntervalSec = 120
	}
	if c.ReportIntervalSec < 60 {
		c.ReportIntervalSec = 60
	}
	if c.ReportIntervalSec > 3600 {
		c.ReportIntervalSec = 3600
	}
	return nil
}

type CRIPCEntry struct {
	Value     string   `json:"value"`
	Score     int      `json:"score"`
	Sources   []string `json:"sources"`
	Evidence  string   `json:"evidence"`
	FirstSeen int64    `json:"first_seen"`
	LastSeen  int64    `json:"last_seen"`
	ExpiresAt int64    `json:"expires_at"`
}

type cripcRecord struct {
	Category  string
	Value     string
	Score     int
	Sources   []string
	Evidence  string
	FirstSeen int64
	LastSeen  int64
	ExpiresAt int64
}

type cripcSnapshot struct {
	Seq       int64
	HeadHash  string
	CreatedAt int64
	Items     map[string]CRIPCEntry // key: cat + "\x00" + value
	Exact     map[string][]*cripcRecord
	CIDRv4    []*netip.Prefix
	CIDRv4Rec [][]*cripcRecord
	CIDRv4Max []netip.Addr // 下标 i：所有 j<=i 的前缀末地址最大值（用于精确二分回溯截断）
	CIDRv6    []*netip.Prefix
	CIDRv6Rec [][]*cripcRecord
	CIDRv6Max []netip.Addr
	Counts    map[string]int
}

type cripcDecision struct {
	Block    bool
	RuleID   int
	Reason   string
	CCWeight int // 0 或 1 表示正常权重
}

type CRIPCHit struct {
	Time     string `json:"time"`
	Unix     int64  `json:"unix"`
	IP       string `json:"ip"`
	Host     string `json:"host"`
	Method   string `json:"method"`
	URI      string `json:"uri"`
	Action   string `json:"action"` // block / observe / cc_tighten / tag
	Profile  string `json:"profile"`
	Summary  string `json:"summary"`
	Category string `json:"category"`
	Score    int    `json:"score"`
	Sources  string `json:"sources"`
	Evidence string `json:"evidence"`
}

type cripcLookupEntry struct {
	CRIPCEntry
	Category        string `json:"category"`
	BlockInBalanced bool   `json:"block_in_balanced"`
}

type cripcLookupResult struct {
	OK           bool               `json:"ok"`
	IP           string             `json:"ip"`
	Found        bool               `json:"found"`
	MaxScore     int                `json:"max_score"`
	Categories   []string           `json:"categories"`
	Entries      []cripcLookupEntry `json:"entries"`
	IsTorExit    bool               `json:"is_tor_exit"`
	BlockInLocal bool               `json:"block_in_local_profile"`
	Profile      string             `json:"profile"`
	Seq          int64              `json:"seq"`
	Whitelisted  bool               `json:"whitelisted_locally"`
}

type CRIPCManager struct {
	snapshot atomic.Pointer[cripcSnapshot]

	syncMu  sync.Mutex
	trigger chan struct{}

	stateMu       sync.Mutex
	state         string
	lastAttemptAt int64
	lastSyncAt    int64
	lastError     string
	lastDeltaNum  int

	ringMu     sync.Mutex
	hits       []CRIPCHit
	lastRingAt map[string]int64

	statBlock   atomic.Int64
	statObserve atomic.Int64
	statTag     atomic.Int64

	httpClient *http.Client
}

type cripcDiskCache struct {
	Seq      int64                 `json:"seq"`
	HeadHash string                `json:"head_hash"`
	Items    map[string]CRIPCEntry `json:"items"`
}

func (a *App) getCRIPC() *CRIPCManager {
	a.cripcOnce.Do(func() {
		m := &CRIPCManager{
			trigger:    make(chan struct{}, 1),
			state:      "idle",
			hits:       make([]CRIPCHit, 0, 64),
			lastRingAt: make(map[string]int64),
			httpClient: &http.Client{
				Transport: &http.Transport{
					MaxIdleConns:        4,
					MaxIdleConnsPerHost: 4,
					IdleConnTimeout:     90 * time.Second,
				},
			},
		}
		if snap, err := m.loadCache(cripcCachePath()); err == nil && snap != nil {
			m.snapshot.Store(snap)
			m.stateMu.Lock()
			m.state = "ok"
			m.lastSyncAt = snap.CreatedAt
			m.stateMu.Unlock()
		}
		a.cripc = m
	})
	return a.cripc
}

func cripcCachePath() string {
	return filepath.Join(DataDir, "cripc_snapshot.json.gz")
}

func (m *CRIPCManager) loadCache(path string) (*cripcSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(io.LimitReader(f, 64<<20))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	var c cripcDiskCache
	if err := json.NewDecoder(io.LimitReader(gz, 512<<20)).Decode(&c); err != nil {
		return nil, err
	}
	if c.Items == nil || c.Seq < 0 || len(c.HeadHash) != 64 {
		return nil, errors.New("CRIPC 缓存内容无效")
	}
	snap := buildCRIPCSnapshot(c.Seq, c.HeadHash, c.Items)
	snap.CreatedAt = time.Now().Unix()
	return snap, nil
}

func (m *CRIPCManager) saveCache(path string, snap *cripcSnapshot) {
	if snap == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0640)
	if err != nil {
		return
	}
	gz := gzip.NewWriter(f)
	encErr := json.NewEncoder(gz).Encode(cripcDiskCache{Seq: snap.Seq, HeadHash: snap.HeadHash, Items: snap.Items})
	closeGzErr := gz.Close()
	closeFErr := f.Close()
	if encErr != nil || closeGzErr != nil || closeFErr != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Rename(tmp, path)
}

func buildCRIPCSnapshot(seq int64, headHash string, items map[string]CRIPCEntry) *cripcSnapshot {
	s := &cripcSnapshot{
		Seq: seq, HeadHash: headHash, CreatedAt: time.Now().Unix(),
		Items:  make(map[string]CRIPCEntry, len(items)),
		Exact:  make(map[string][]*cripcRecord, len(items)),
		Counts: make(map[string]int, len(CRIPCCategories)),
	}
	type cidrPair struct {
		prefix netip.Prefix
		rec    *cripcRecord
	}
	var c4, c6 []cidrPair
	for k, e := range items {
		parts := strings.SplitN(k, "\x00", 2)
		cat := parts[0]
		cp := CRIPCEntry(e)
		s.Items[k] = cp
		s.Counts[cat]++
		r := &cripcRecord{
			Category: cat, Value: e.Value, Score: e.Score,
			Sources: e.Sources, Evidence: e.Evidence, FirstSeen: e.FirstSeen, LastSeen: e.LastSeen, ExpiresAt: e.ExpiresAt,
		}
		val := strings.TrimSpace(e.Value)
		if strings.Contains(val, "/") {
			p, err := netip.ParsePrefix(val)
			if err != nil {
				continue
			}
			p = p.Masked()
			if p.Addr().Is4() {
				c4 = append(c4, cidrPair{p, r})
			} else {
				c6 = append(c6, cidrPair{p, r})
			}
		} else {
			a, err := netip.ParseAddr(val)
			if err != nil {
				continue
			}
			s.Exact[a.Unmap().String()] = append(s.Exact[a.Unmap().String()], r)
		}
	}
	sort.Slice(c4, func(i, j int) bool { return c4[i].prefix.Addr().Compare(c4[j].prefix.Addr()) < 0 })
	s.CIDRv4 = make([]*netip.Prefix, len(c4))
	s.CIDRv4Rec = make([][]*cripcRecord, len(c4))
	s.CIDRv4Max = make([]netip.Addr, len(c4))
	for i, cp := range c4 {
		p := cp.prefix
		s.CIDRv4[i] = &p
		s.CIDRv4Rec[i] = []*cripcRecord{cp.rec}
		s.CIDRv4Max[i] = cripcPrefixLastAddr(p)
		if i > 0 && s.CIDRv4Max[i-1].Compare(s.CIDRv4Max[i]) > 0 {
			s.CIDRv4Max[i] = s.CIDRv4Max[i-1]
		}
	}
	sort.Slice(c6, func(i, j int) bool { return c6[i].prefix.Addr().Compare(c6[j].prefix.Addr()) < 0 })
	s.CIDRv6 = make([]*netip.Prefix, len(c6))
	s.CIDRv6Rec = make([][]*cripcRecord, len(c6))
	s.CIDRv6Max = make([]netip.Addr, len(c6))
	for i, cp := range c6 {
		p := cp.prefix
		s.CIDRv6[i] = &p
		s.CIDRv6Rec[i] = []*cripcRecord{cp.rec}
		s.CIDRv6Max[i] = cripcPrefixLastAddr(p)
		if i > 0 && s.CIDRv6Max[i-1].Compare(s.CIDRv6Max[i]) > 0 {
			s.CIDRv6Max[i] = s.CIDRv6Max[i-1]
		}
	}
	return s
}

func cripcPrefixLastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	hostBits := p.Addr().BitLen() - p.Bits()
	for i := len(b) - 1; i >= 0 && hostBits > 0; i-- {
		if hostBits >= 8 {
			b[i] = 0xff
			hostBits -= 8
		} else {
			b[i] |= byte((1 << uint(hostBits)) - 1)
			hostBits = 0
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func (s *cripcSnapshot) match(addr netip.Addr, nowUnix int64) []*cripcRecord {
	if s == nil || !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap()
	var out []*cripcRecord
	addIfLive := func(recs []*cripcRecord) {
		for _, r := range recs {
			if r.ExpiresAt > 0 && nowUnix > r.ExpiresAt {
				continue
			}
			out = append(out, r)
		}
	}
	addIfLive(s.Exact[addr.String()])

	if addr.Is4() {
		pos := sort.Search(len(s.CIDRv4), func(i int) bool {
			return s.CIDRv4[i].Addr().Compare(addr) > 0
		})
		for i := pos - 1; i >= 0 && s.CIDRv4Max[i].Compare(addr) >= 0; i-- {
			if s.CIDRv4[i].Contains(addr) {
				addIfLive(s.CIDRv4Rec[i])
			}
		}
	} else {
		pos := sort.Search(len(s.CIDRv6), func(i int) bool {
			return s.CIDRv6[i].Addr().Compare(addr) > 0
		})
		for i := pos - 1; i >= 0 && s.CIDRv6Max[i].Compare(addr) >= 0; i-- {
			if s.CIDRv6[i].Contains(addr) {
				addIfLive(s.CIDRv6Rec[i])
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Score > out[j].Score
	})
	return out
}

func crEntryBlockInBalanced(cat string, score int) bool {
	switch cat {
	case "webattack":
		return score >= 85
	case "c2":
		return score >= 80
	case "drop-cidr":
		return true
	}
	return false
}

func crEntryBlockInStrict(cat string, score int) bool {
	switch cat {
	case "webattack":
		return score >= 60
	case "c2":
		return score >= 60
	case "drop-cidr":
		return true
	}
	return false
}

var (
	cripcNonGlobalExtra = mustParsePrefixes([]string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
	})
	cripcCFPrefixes = mustParsePrefixes(append(append([]string{}, FALLBACK_CF_V4_LOCAL...), FALLBACK_CF_V6_LOCAL...))
)

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func isCRIPSafeIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	// CGNAT 100.64.0.0/10、文档段、基准测试段、保留段等非真实公网终端地址一律豁免
	for _, p := range cripcNonGlobalExtra {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Inspect 在 proxy.go 的白名单检查之后调用：返回拦截决策或 CC 收紧权重，并记录环形缓冲与阻断事件。
func (m *CRIPCManager) Inspect(a *App, ipStr, ua, method, host, uri, siteMode string) cripcDecision {
	cfg := a.getConfig().CRIPC
	dec := cripcDecision{CCWeight: 1}
	if !cfg.Enabled {
		return dec
	}
	snap := m.snapshot.Load()
	if snap == nil {
		return dec
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !isCRIPSafeIP(addr) {
		return dec
	}
	recs := snap.match(addr, time.Now().Unix())
	if len(recs) == 0 {
		return dec
	}
	if a.isWhitelisted(ipStr) {
		return dec
	}
	// Cloudflare 官方回源段硬豁免（防止上游源误标 CDN 节点）
	for _, p := range cripcCFPrefixes {
		if p.Contains(addr.Unmap()) {
			return dec
		}
	}
	// 仅 UA 疑似搜索引擎蜘蛛时才做带缓存的双向 DNS 验证，避免普通请求引入 DNS 开销
	if matchSpiderFamilyByUA(ua) != nil {
		if ok, _ := a.isVerifiedSearchSpider(ipStr, ua); ok {
			return dec
		}
	}
	enabledCats := map[string]bool{}
	for _, c := range cfg.Categories {
		enabledCats[c] = true
	}

	var (
		bestBlock  *cripcRecord
		scannerHit *cripcRecord
		tagOnly    *cripcRecord
	)
	for _, r := range recs {
		if !enabledCats[r.Category] {
			continue
		}
		switch r.Category {
		case "tor-exit":
			if tagOnly == nil {
				tagOnly = r
			}
		case "scanner":
			if scannerHit == nil {
				scannerHit = r
			}
		case "webattack", "c2", "drop-cidr":
			isBlk := false
			if cfg.Profile == "strict" {
				isBlk = crEntryBlockInStrict(r.Category, r.Score)
			} else {
				isBlk = crEntryBlockInBalanced(r.Category, r.Score)
			}
			if isBlk && bestBlock == nil {
				bestBlock = r
			} else if !isBlk && tagOnly == nil {
				tagOnly = r
			}
		}
	}

	summaryParts := make([]string, 0, len(recs))
	for _, r := range recs {
		summaryParts = append(summaryParts, fmt.Sprintf("%s(%d)", r.Category, r.Score))
	}
	summary := strings.Join(summaryParts, ", ")

	mkHit := func(action string, r *cripcRecord) CRIPCHit {
		h := CRIPCHit{
			Time: time.Now().Format("2006-01-02 15:04:05"), Unix: time.Now().Unix(),
			IP: ipStr, Host: host, Method: method, URI: uri,
			Action: action, Profile: cfg.Profile, Summary: summary,
		}
		if r != nil {
			h.Category = r.Category
			h.Score = r.Score
			h.Sources = strings.Join(r.Sources, ",")
			h.Evidence = r.Evidence
		}
		return h
	}

	if bestBlock != nil {
		if cfg.Profile == "observe" || siteMode == "observe" {
			m.pushHit(mkHit("observe", bestBlock), false)
			m.statObserve.Add(1)
			return dec
		}
		ruleID := CRIPCRuleWebAttack
		switch bestBlock.Category {
		case "c2":
			ruleID = CRIPCRuleC2
		case "drop-cidr":
			ruleID = CRIPCRuleDropCIDR
		}
		reason := fmt.Sprintf("CRIPC 风险 IP 命中: %s(score=%d)", bestBlock.Category, bestBlock.Score)
		detail := fmt.Sprintf("分类 %s，分数 %d，来源 %s；情报 %s", bestBlock.Category, bestBlock.Score, strings.Join(bestBlock.Sources, ","), bestBlock.Evidence)
		if len(detail) > 500 {
			detail = detail[:500]
		}
		a.events.Add(SecurityEvent{
			IP: ipStr, Host: host, Method: method, URI: maskURI(uri),
			Category: "cripc", Action: "403", Mode: siteMode,
			RuleID: ruleID, RuleIDs: []int{ruleID}, RuleMsg: reason,
			UserAgent: ua, Detail: detail,
		})
		m.pushHit(mkHit("block", bestBlock), true)
		m.statBlock.Add(1)
		return cripcDecision{Block: true, RuleID: ruleID, Reason: reason, CCWeight: 1}
	}

	if scannerHit != nil {
		if cfg.Profile == "observe" || siteMode == "observe" {
			m.pushHit(mkHit("observe", scannerHit), false)
			m.statObserve.Add(1)
			return dec
		}
		weight := 2
		if cfg.Profile == "strict" {
			weight = 3
		}
		m.pushHit(mkHit("cc_tighten", scannerHit), false)
		m.statTag.Add(1)
		return cripcDecision{CCWeight: weight}
	}

	if tagOnly != nil {
		m.pushHit(mkHit("tag", tagOnly), false)
		m.statTag.Add(1)
	}
	return dec
}

func (m *CRIPCManager) pushHit(h CRIPCHit, force bool) {
	m.ringMu.Lock()
	defer m.ringMu.Unlock()
	if m.lastRingAt == nil {
		m.lastRingAt = make(map[string]int64)
	}
	if !force {
		key := h.Action + "|" + h.IP + "|" + h.Category
		now := time.Now().Unix()
		if last, ok := m.lastRingAt[key]; ok && now-last < 60 {
			return
		}
		if len(m.lastRingAt) > 20000 {
			m.lastRingAt = make(map[string]int64)
		}
		m.lastRingAt[key] = now
	}
	m.hits = append(m.hits, h)
	if len(m.hits) > 200 {
		m.hits = m.hits[len(m.hits)-200:]
	}
}

func (m *CRIPCManager) Status(a *App) map[string]interface{} {
	cfg := a.getConfig().CRIPC
	snap := m.snapshot.Load()
	m.stateMu.Lock()
	state := m.state
	lastAttempt := m.lastAttemptAt
	lastSync := m.lastSyncAt
	lastErr := m.lastError
	lastDelta := m.lastDeltaNum
	m.stateMu.Unlock()
	if !cfg.Enabled {
		state = "disabled"
	} else if state == "disabled" {
		state = "idle"
	}
	counts := map[string]int{}
	var seq int64
	var headHash string
	var snapCreated int64
	if snap != nil {
		for k, v := range snap.Counts {
			counts[k] = v
		}
		seq = snap.Seq
		headHash = snap.HeadHash
		snapCreated = snap.CreatedAt
	}
	m.ringMu.Lock()
	hits := make([]CRIPCHit, 0, len(m.hits))
	for i := len(m.hits) - 1; i >= 0; i-- {
		hits = append(hits, m.hits[i])
	}
	m.ringMu.Unlock()
	if len(hits) > 100 {
		hits = hits[:100]
	}
	pubHex := cfg.PubKeyHex
	pubID := ""
	if len(pubHex) >= 16 {
		raw, err := hex.DecodeString(pubHex)
		if err == nil {
			sum := sha256.Sum256(raw)
			pubID = hex.EncodeToString(sum[:])[:32]
		}
	}
	return map[string]interface{}{
		"ok":                true,
		"enabled":           cfg.Enabled,
		"profile":           cfg.Profile,
		"categories":        cfg.Categories,
		"feed_url":          cfg.FeedURL,
		"sync_interval_sec": cfg.SyncIntervalSec,
		"pubkey_id":         pubID,
		"state":             state,
		"seq":               seq,
		"head_hash":         headHash,
		"snapshot_created":  snapCreated,
		"last_attempt_at":   lastAttempt,
		"last_sync_at":      lastSync,
		"last_error":        lastErr,
		"last_delta_num":    lastDelta,
		"counts":            counts,
		"block_total":       m.statBlock.Load(),
		"observe_total":     m.statObserve.Load(),
		"tag_total":         m.statTag.Load(),
		"recent_hits":       hits,
	}
}

func (m *CRIPCManager) Lookup(a *App, ipStr string) map[string]interface{} {
	ipStr = strings.TrimSpace(ipStr)
	addr, err := netip.ParseAddr(ipStr)
	res := map[string]interface{}{"ok": true, "ip": ipStr, "found": false}
	if err != nil {
		return map[string]interface{}{"ok": false, "error": "无效的 IP 地址"}
	}
	cfg := a.getConfig().CRIPC
	res["whitelisted_locally"] = a.isWhitelisted(ipStr)
	res["profile"] = cfg.Profile
	snap := m.snapshot.Load()
	entries := make([]cripcLookupEntry, 0)
	cats := make([]string, 0)
	maxScore := 0
	tor := false
	anyLocalBlock := false
	if snap != nil {
		res["seq"] = snap.Seq
		now := time.Now().Unix()
		for _, r := range snap.match(addr, now) {
			cats = append(cats, r.Category)
			if r.Score > maxScore {
				maxScore = r.Score
			}
			if r.Category == "tor-exit" {
				tor = true
			}
			blkBal := crEntryBlockInBalanced(r.Category, r.Score)
			blkLocal := false
			if cfg.Profile == "strict" {
				blkLocal = crEntryBlockInStrict(r.Category, r.Score)
			} else {
				blkLocal = blkBal
			}
			if r.Category == "scanner" || r.Category == "tor-exit" {
				blkLocal = false
			}
			if blkLocal {
				anyLocalBlock = true
			}
			entries = append(entries, cripcLookupEntry{
				CRIPCEntry: CRIPCEntry{
					Value: r.Value, Score: r.Score, Sources: r.Sources, Evidence: r.Evidence,
					FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, ExpiresAt: r.ExpiresAt,
				},
				Category: r.Category, BlockInBalanced: blkBal,
			})
		}
	}
	sort.Strings(cats)
	res["found"] = len(entries) > 0
	res["categories"] = cats
	res["max_score"] = maxScore
	res["entries"] = entries
	res["is_tor_exit"] = tor
	res["block_in_local_profile"] = anyLocalBlock
	return res
}

func (m *CRIPCManager) TriggerSync() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

func (m *CRIPCManager) Run(a *App) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var lastAttempt time.Time
	for range ticker.C {
		cfg := a.getConfig().CRIPC
		if !cfg.Enabled {
			continue
		}
		due := false
		// 尚未持有快照（或刚启用）时立即同步，不受间隔限制
		if m.snapshot.Load() == nil || lastAttempt.IsZero() {
			due = true
		} else if time.Since(lastAttempt) >= time.Duration(cfg.SyncIntervalSec)*time.Second {
			due = true
		}
		select {
		case <-m.trigger:
			due = true
		default:
		}
		if !due {
			continue
		}
		lastAttempt = time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		err := m.SyncNow(ctx, cfg)
		cancel()
		if err != nil && !errors.Is(err, ErrCRIpcSyncBusy) {
			log.Printf("[kwafd] CRIPC 情报同步失败: %v", err)
		}
	}
}

func (m *CRIPCManager) SyncNow(ctx context.Context, cfg CRIPCConfig) error {
	if err := cfg.normalize(); err != nil {
		return err
	}
	if !m.syncMu.TryLock() {
		return ErrCRIpcSyncBusy
	}
	defer m.syncMu.Unlock()

	m.stateMu.Lock()
	m.state = "syncing"
	m.lastAttemptAt = time.Now().Unix()
	m.stateMu.Unlock()

	err := m.syncLocked(ctx, cfg)
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if err != nil {
		m.state = "error"
		m.lastError = err.Error()
		return err
	}
	m.state = "ok"
	m.lastError = ""
	m.lastSyncAt = time.Now().Unix()
	return nil
}

func (m *CRIPCManager) fetchBytes(ctx context.Context, url string, timeout time.Duration, maxBytes int64, isAPI bool) ([]byte, int, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, "GET", url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "KWAF-CRIPC/"+KWAFDVersion)
	req.Header.Set("Cache-Control", "no-cache")
	if isAPI {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(b)) > maxBytes {
		return nil, resp.StatusCode, fmt.Errorf("CRIPC 响应超过大小上限: %s", url)
	}
	return b, resp.StatusCode, nil
}

type cripcHead struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	Min  int64  `json:"min_seq"`
}

type cripcManifest struct {
	Format        string `json:"format"`
	Seq           int64  `json:"seq"`
	DeltaHeadHash string `json:"delta_head_hash"`
	PubkeyID      string `json:"pubkey_id"`
	Files         map[string]struct {
		SHA256 string `json:"sha256"`
		Count  int    `json:"count"`
	} `json:"files"`
}

type cripcDeltaResp struct {
	OK        bool   `json:"ok"`
	NextSeq   int64  `json:"next_seq"`
	LatestSeq int64  `json:"latest_seq"`
	MinSeq    int64  `json:"min_seq"`
	Partial   bool   `json:"partial"`
	Reset     bool   `json:"reset"`
	Error     string `json:"error"`
	Records   []struct {
		Seq      int64  `json:"seq"`
		PrevHash string `json:"prev_hash"`
		Hash     string `json:"hash"`
		Payload  string `json:"payload"`
	} `json:"records"`
}

func (m *CRIPCManager) syncLocked(ctx context.Context, cfg CRIPCConfig) error {
	pub, err := hex.DecodeString(cfg.PubKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("CRIPC Ed25519 公钥无效")
	}
	feedBase := cfg.FeedURL + "/feed/v1"

	// 1. 拉取并验签 delta_head.json
	headRaw, code, err := m.fetchBytes(ctx, feedBase+"/delta_head.json", 15*time.Second, 1<<20, false)
	if err != nil || code != 200 {
		return fmt.Errorf("获取 delta_head.json 失败 (HTTP %d): %v", code, err)
	}
	headSigB64, code, err := m.fetchBytes(ctx, feedBase+"/delta_head.sig", 15*time.Second, 1<<20, false)
	if err != nil || code != 200 {
		return fmt.Errorf("获取 delta_head.sig 失败 (HTTP %d): %v", code, err)
	}
	headSig, err := base64DecodeStd(strings.TrimSpace(string(headSigB64)))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), headRaw, headSig) {
		return errors.New("delta_head Ed25519 签名验证失败，已拒绝更新情报")
	}
	var head cripcHead
	if err := json.Unmarshal(headRaw, &head); err != nil || head.Seq < 0 || len(head.Hash) != 64 || head.Min < 0 {
		return errors.New("delta_head.json 格式无效")
	}

	snap := m.snapshot.Load()
	if snap != nil && snap.Seq == head.Seq && snap.HeadHash == head.Hash {
		m.stateMu.Lock()
		m.lastDeltaNum = 0
		m.stateMu.Unlock()
		return nil
	}

	// 2. 判断走全量快照还是哈希链增量
	if snap == nil || head.Seq < snap.Seq || snap.Seq < head.Min {
		return m.fullBootstrap(ctx, cfg, pub, feedBase, head)
	}

	items := make(map[string]CRIPCEntry, len(snap.Items))
	for k, v := range snap.Items {
		items[k] = v
	}
	curSeq, curHash := snap.Seq, snap.HeadHash
	totalDelta := 0
	for page := 0; page < 30; page++ {
		if curSeq >= head.Seq {
			break
		}
		u := fmt.Sprintf("%s/api/delta?since=%d", cfg.FeedURL, curSeq)
		body, code, err := m.fetchBytes(ctx, u, 30*time.Second, 16<<20, true)
		if err != nil {
			return fmt.Errorf("拉取增量失败: %w", err)
		}
		if code == 429 {
			return errors.New("CRIPC 增量接口限速中 (HTTP 429)，等待下一同步周期自动重试")
		}
		if code == 409 {
			return m.fullBootstrap(ctx, cfg, pub, feedBase, head)
		}
		if code != 200 {
			return fmt.Errorf("增量接口返回 HTTP %d", code)
		}
		var dr cripcDeltaResp
		if err := json.Unmarshal(body, &dr); err != nil {
			return fmt.Errorf("增量响应 JSON 解析失败: %w", err)
		}
		if dr.Reset || code == 409 {
			return m.fullBootstrap(ctx, cfg, pub, feedBase, head)
		}
		if !dr.OK {
			return fmt.Errorf("增量接口返回错误: %s", dr.Error)
		}
		if len(dr.Records) == 0 {
			break
		}
		for _, rec := range dr.Records {
			if rec.Seq != curSeq+1 {
				return fmt.Errorf("增量序号不连续（期望 %d，实际 %d），放弃本轮更新", curSeq+1, rec.Seq)
			}
			if rec.PrevHash != curHash {
				return errors.New("增量哈希链 prev_hash 断裂，放弃本轮更新")
			}
			sum := sha256.Sum256([]byte(rec.PrevHash + "\n" + rec.Payload))
			if hex.EncodeToString(sum[:]) != strings.ToLower(rec.Hash) {
				return errors.New("增量哈希链 hash 校验失败，放弃本轮更新")
			}
			var chg struct {
				Cat   string      `json:"cat"`
				Op    string      `json:"op"`
				Value string      `json:"value"`
				Entry *CRIPCEntry `json:"entry"`
			}
			if err := json.Unmarshal([]byte(rec.Payload), &chg); err != nil {
				return fmt.Errorf("增量 payload 解析失败: %w", err)
			}
			key := chg.Cat + "\x00" + chg.Value
			switch chg.Op {
			case "upsert":
				if chg.Entry == nil {
					return errors.New("增量 upsert 缺少 entry 字段")
				}
				e := *chg.Entry
				if e.Value == "" {
					e.Value = chg.Value
				}
				items[key] = e
			case "del":
				delete(items, key)
			default:
				return fmt.Errorf("未知增量操作: %s", chg.Op)
			}
			curSeq = rec.Seq
			curHash = rec.Hash
			totalDelta++
		}
		if !dr.Partial {
			// 服务端认为已返回全部匹配记录；若仍落后继续下一轮分页，否则结束
			if curSeq < head.Seq {
				continue
			}
			break
		}
	}
	if curSeq != head.Seq || !strings.EqualFold(curHash, head.Hash) {
		// 链头在本轮拉取过程中又前进了：只要链式哈希已验证且连续，采用已验证到的位置（下一轮再追平）
		if curSeq < head.Seq && totalDelta > 0 {
			log.Printf("[kwafd] CRIPC 增量已验证推进至 seq=%d（链头当前 %d），下轮继续追平", curSeq, head.Seq)
		} else {
			return fmt.Errorf("增量链尾与已验签链头不一致 (seq %d/%d)，为保证一致性本轮不落库", curSeq, head.Seq)
		}
	}
	newSnap := buildCRIPCSnapshot(curSeq, curHash, items)
	m.snapshot.Store(newSnap)
	m.saveCache(cripcCachePath(), newSnap)
	m.stateMu.Lock()
	m.lastDeltaNum = totalDelta
	m.stateMu.Unlock()
	log.Printf("[kwafd] CRIPC 增量同步完成：seq %d -> %d（应用变更 %d 条）", snap.Seq, curSeq, totalDelta)
	return nil
}

func (m *CRIPCManager) fullBootstrap(ctx context.Context, cfg CRIPCConfig, pub []byte, feedBase string, head cripcHead) error {
	manifestRaw, code, err := m.fetchBytes(ctx, feedBase+"/manifest.json", 15*time.Second, 4<<20, false)
	if err != nil || code != 200 {
		return fmt.Errorf("获取 manifest.json 失败 (HTTP %d): %v", code, err)
	}
	manifestSigB64, code, err := m.fetchBytes(ctx, feedBase+"/manifest.sig", 15*time.Second, 1<<20, false)
	if err != nil || code != 200 {
		return fmt.Errorf("获取 manifest.sig 失败 (HTTP %d): %v", code, err)
	}
	manifestSig, err := base64DecodeStd(strings.TrimSpace(string(manifestSigB64)))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), manifestRaw, manifestSig) {
		return errors.New("manifest Ed25519 签名验证失败，拒绝引导快照")
	}
	var mf cripcManifest
	if err := json.Unmarshal(manifestRaw, &mf); err != nil || mf.Format != "cripc-feed-v1" {
		return errors.New("manifest.json 格式无效")
	}
	if mf.Seq != head.Seq || !strings.EqualFold(mf.DeltaHeadHash, head.Hash) {
		// 快照与链头不在同一代次（拉取间隙流水线刚好发布新代次）：本轮放弃，下轮 5-90s 内重试即可
		return fmt.Errorf("manifest(seq=%d) 与 delta_head(seq=%d) 代次暂不一致，等待下一轮自动重试", mf.Seq, head.Seq)
	}

	items := make(map[string]CRIPCEntry)
	for _, cat := range CRIPCCategories {
		meta, ok := mf.Files[cat]
		if !ok {
			return fmt.Errorf("manifest 缺少分类 %s", cat)
		}
		catRaw, code, err := m.fetchBytes(ctx, feedBase+"/"+cat+".json", 120*time.Second, 128<<20, false)
		if err != nil || code != 200 {
			return fmt.Errorf("下载分类 %s 失败 (HTTP %d): %v", cat, code, err)
		}
		sum := sha256.Sum256(catRaw)
		if hex.EncodeToString(sum[:]) != strings.ToLower(meta.SHA256) {
			return fmt.Errorf("分类 %s SHA-256 校验失败，拒绝加载", cat)
		}
		var cf struct {
			Category string       `json:"category"`
			Count    int          `json:"count"`
			Entries  []CRIPCEntry `json:"entries"`
		}
		if err := json.Unmarshal(catRaw, &cf); err != nil {
			return fmt.Errorf("解析分类 %s JSON 失败: %w", cat, err)
		}
		if len(cf.Entries) != meta.Count {
			return fmt.Errorf("分类 %s 条数与 manifest 不符 (%d != %d)", cat, len(cf.Entries), meta.Count)
		}
		for _, e := range cf.Entries {
			if e.Value == "" {
				continue
			}
			items[cat+"\x00"+e.Value] = e
		}
	}
	newSnap := buildCRIPCSnapshot(mf.Seq, strings.ToLower(mf.DeltaHeadHash), items)
	m.snapshot.Store(newSnap)
	m.saveCache(cripcCachePath(), newSnap)
	m.stateMu.Lock()
	m.lastDeltaNum = 0
	m.stateMu.Unlock()
	log.Printf("[kwafd] CRIPC 全量快照引导完成：seq=%d，总条目 %d", newSnap.Seq, len(items))
	return nil
}

func base64DecodeStd(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	return base64.StdEncoding.DecodeString(s)
}

// Cloudflare 官方回源网段静态兜底（与 CRIPC 流水线硬白名单一致）
var (
	FALLBACK_CF_V4_LOCAL = []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	}
	FALLBACK_CF_V6_LOCAL = []string{
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	}
)
