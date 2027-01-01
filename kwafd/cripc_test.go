package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCRIPCConfigNormalize(t *testing.T) {
	c := DefaultCRIPCConfig()
	if err := c.normalize(); err != nil {
		t.Fatalf("默认配置应合法: %v", err)
	}
	if c.Enabled || c.Profile != "balanced" || c.SyncIntervalSec != 90 || c.FeedURL != CRIPCOfficialFeedURL {
		t.Fatalf("默认配置不符合预期: %+v", c)
	}
	c2 := CRIPCConfig{Profile: "weird"}
	if err := c2.normalize(); err == nil {
		t.Fatal("非法 profile 应报错")
	}
	c3 := CRIPCConfig{SyncIntervalSec: 5, Categories: []string{"scanner", "scanner", "bad-cat"}, PubKeyHex: "zz"}
	if err := c3.normalize(); err == nil {
		t.Fatal("非法公钥应报错")
	}
	c3.PubKeyHex = CRIPCOfficialPubKeyHex
	if err := c3.normalize(); err != nil {
		t.Fatalf("修正公钥后应合法: %v", err)
	}
	if c3.SyncIntervalSec != 60 || len(c3.Categories) != 1 || c3.Categories[0] != "scanner" {
		t.Fatalf("归一化结果异常: %+v", c3)
	}

	// 兼容旧配置：mergeConfigJSON 未携带 crip 字段时保留默认配置段
	base := DefaultConfig()
	next, err := mergeConfigJSON(base, []byte(`{"web_block_status": 403}`))
	if err != nil {
		t.Fatalf("mergeConfigJSON 失败: %v", err)
	}
	if next.CRIPC.FeedURL != CRIPCOfficialFeedURL || next.CRIPC.SyncIntervalSec != 90 {
		t.Fatalf("旧配置合并后 CRIPC 默认值丢失: %+v", next.CRIPC)
	}
}

func TestCRIPCSnapshotExactAndCIDR(t *testing.T) {
	now := time.Now().Unix()
	items := map[string]CRIPCEntry{
		"webattack\x001.2.3.4":     {Value: "1.2.3.4", Score: 90, Sources: []string{"a"}, ExpiresAt: now + 3600},
		"scanner\x001.2.3.4":       {Value: "1.2.3.4", Score: 55, Sources: []string{"b"}, ExpiresAt: now + 3600},
		"webattack\x002001:db8::1": {Value: "2001:db8::1", Score: 60, ExpiresAt: now + 3600},
		"drop-cidr\x0010.0.0.0/8":  {Value: "10.0.0.0/8", Score: 95, ExpiresAt: now + 3600},
		"scanner\x0010.1.0.0/16":   {Value: "10.1.0.0/16", Score: 50, ExpiresAt: now + 3600},
		"webattack\x0010.2.0.0/24": {Value: "10.2.0.0/24", Score: 90, ExpiresAt: now - 10}, // 已过期
	}
	s := buildCRIPCSnapshot(7, CRIPCGenesisHash, items)

	got := s.match(netip.MustParseAddr("1.2.3.4"), now)
	if len(got) != 2 {
		t.Fatalf("精确 IP 多分类命中异常: %+v", got)
	}
	// 二分回溯测试：10.200.1.1 不在紧邻的 10.1.0.0/16 内，但更早的 10.0.0.0/8 必须仍能命中（CIDRv4Max 后缀最大值截断）
	gotC := s.match(netip.MustParseAddr("10.200.1.1"), now)
	if len(gotC) != 1 || gotC[0].Category != "drop-cidr" {
		t.Fatalf("重叠/跨段 CIDR 回溯失败: %+v", gotC)
	}
	// 已过期 CIDR 不应命中
	if gotExp := s.match(netip.MustParseAddr("10.2.0.5"), now); len(gotExp) != 1 {
		t.Fatalf("过期条目过滤失败: %+v", gotExp)
	}
	// IPv6 匹配
	if got6 := s.match(netip.MustParseAddr("2001:db8::1"), now); len(got6) != 1 || got6[0].Category != "webattack" {
		t.Fatalf("IPv6 精确命中失败: %+v", got6)
	}
}

func newTestAppForCRIPC(t *testing.T, cfg *Config) *App {
	t.Helper()
	dir := t.TempDir()
	el := NewEventLog(filepath.Join(dir, "logs"), filepath.Join(dir, "data"))
	t.Cleanup(func() { el.Close() })
	if cfg.Whitelist == nil {
		cfg.Whitelist = []string{"127.0.0.0/8"}
	}
	prefs, err := compilePrefixes(cfg.Whitelist)
	if err != nil {
		t.Fatal(err)
	}
	return &App{
		cfg:      cfg,
		events:   el,
		prefixes: prefs,
	}
}

func TestCRIPCInspectProfilesAndWhitelist(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()
	items := map[string]CRIPCEntry{
		"webattack\x009.9.9.1":    {Value: "9.9.9.1", Score: 86, Sources: []string{"s1", "s2"}, ExpiresAt: exp},
		"webattack\x009.9.9.2":    {Value: "9.9.9.2", Score: 68, Sources: []string{"s1"}, ExpiresAt: exp},
		"scanner\x009.9.9.3":      {Value: "9.9.9.3", Score: 60, Sources: []string{"ssh"}, ExpiresAt: exp},
		"tor-exit\x009.9.9.4":     {Value: "9.9.9.4", Score: 10, Sources: []string{"tor"}, ExpiresAt: exp},
		"drop-cidr\x009.9.8.0/24": {Value: "9.9.8.0/24", Score: 95, Sources: []string{"drop"}, ExpiresAt: exp},
	}
	snap := buildCRIPCSnapshot(5, CRIPCGenesisHash, items)

	mk := func() *App {
		c := DefaultConfig()
		c.CRIPC.Enabled = true
		c.Whitelist = []string{"9.9.9.99"}
		return newTestAppForCRIPC(t, c)
	}

	// 均衡档：86 分硬拦、68 分不拦、scanner 给 CC 2 倍权重、Tor 只标签、DROP 拦截
	a := mk()
	m := &CRIPCManager{}
	m.snapshot.Store(snap)
	a.cripc = m
	if d := m.Inspect(a, "9.9.9.1", "Mozilla/5.0", "GET", "example.com", "/", "block"); !d.Block || d.RuleID != CRIPCRuleWebAttack {
		t.Fatalf("均衡档 86 分应拦截: %+v", d)
	}
	if d := m.Inspect(a, "9.9.9.2", "Mozilla/5.0", "GET", "example.com", "/", "block"); d.Block || d.CCWeight != 1 {
		t.Fatalf("均衡档单机 68 分不应拦截: %+v", d)
	}
	if d := m.Inspect(a, "9.9.9.3", "Mozilla/5.0", "GET", "example.com", "/", "block"); d.Block || d.CCWeight != 2 {
		t.Fatalf("均衡档 scanner 应只给 2 倍 CC 权重: %+v", d)
	}
	if d := m.Inspect(a, "9.9.9.4", "Mozilla/5.0", "GET", "example.com", "/", "block"); d.Block || d.CCWeight != 1 {
		t.Fatalf("Tor 出口在所有档位都不应拦截: %+v", d)
	}
	if d := m.Inspect(a, "9.9.8.77", "Mozilla/5.0", "GET", "example.com", "/", "block"); !d.Block || d.RuleID != CRIPCRuleDropCIDR {
		t.Fatalf("DROP 网段命中应拦截: %+v", d)
	}

	// 严格档：68 分拦截、scanner 3 倍 CC
	a.cfg.CRIPC.Profile = "strict"
	if d := m.Inspect(a, "9.9.9.2", "Mozilla/5.0", "GET", "example.com", "/", "block"); !d.Block {
		t.Fatalf("严格档 68 分应拦截: %+v", d)
	}
	if d := m.Inspect(a, "9.9.9.3", "Mozilla/5.0", "GET", "example.com", "/", "block"); d.Block || d.CCWeight != 3 {
		t.Fatalf("严格档 scanner 应为 3 倍 CC 权重: %+v", d)
	}

	// CRIPC 观察档 / 站点观察模式不拦截
	a.cfg.CRIPC.Profile = "observe"
	if d := m.Inspect(a, "9.9.9.1", "Mozilla/5.0", "GET", "example.com", "/", "block"); d.Block {
		t.Fatal("CRIPC 观察档不应拦截")
	}
	a.cfg.CRIPC.Profile = "balanced"
	if d := m.Inspect(a, "9.9.9.1", "Mozilla/5.0", "GET", "example.com", "/", "observe"); d.Block {
		t.Fatal("站点观察模式不应拦截")
	}

	// 豁免：全局白名单、私网、回环、CF 回源段、非全局地址
	for _, ip := range []string{"9.9.9.99", "10.0.0.1", "127.0.0.1", "104.16.1.1", "100.64.0.1", "192.0.2.10"} {
		if d := m.Inspect(a, ip, "Mozilla/5.0", "GET", "example.com", "/", "block"); d.Block || d.CCWeight != 1 {
			t.Fatalf("IP %s 属于硬豁免范围不应被 CRIPC 处置: %+v", ip, d)
		}
	}

	// 默认关闭
	a.cfg.CRIPC.Enabled = false
	if d := m.Inspect(a, "9.9.9.1", "Mozilla/5.0", "GET", "example.com", "/", "block"); d.Block {
		t.Fatal("CRIPC 未启用时不应拦截")
	}
}

func TestAllowWeightedScannerFactor(t *testing.T) {
	rl := NewRateLimiter()
	// 容量 4 个令牌，weight=2 消耗双倍，因此第 3 次（累计权重 6）应被拒
	ok1, _ := rl.AllowWeighted("k", 2, 4, 60)
	ok2, _ := rl.AllowWeighted("k", 2, 4, 60)
	ok3, _ := rl.AllowWeighted("k", 2, 4, 60)
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("加权限流不符合预期: %v %v %v", ok1, ok2, ok3)
	}
	// 原有 Allow 行为不变（weight=1）
	okA, _ := rl.Allow("plain", 2, 60)
	okB, _ := rl.Allow("plain", 2, 60)
	okC, _ := rl.Allow("plain", 2, 60)
	if !okA || !okB || okC {
		t.Fatal("Allow 默认权重行为异常")
	}
}

// ---- 跨语言（Python 流水线签名 → Go 客户端验签/哈希链）端到端向量测试 ----

const (
	vecPubHex         = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	vecH0Raw          = "{\"hash\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"min_seq\":0,\"seq\":0}"
	vecH0Sig          = "cGI+mIvnKsaj6A+7ONIYnP7RrNETbh1lPmzLedHZjgBpkinb/hgJ8OHPLvNiY5Tje0tMmfg2qwa/hVTRwKIxDA=="
	vecHNRaw          = "{\"hash\":\"b15c8c1e9568eb690ab3b15656581bbdde4e5c6a65084e1bc9ba9128cba7011d\",\"min_seq\":0,\"seq\":2}"
	vecHNSig          = "jW4lt4rZeYzSobKdzYgDdpeMjV3+UOaagE7Fhf0+2GRoCVXdlam0cI0brwJRbDcVPYANqyUE8j37ecn2SqVIBA=="
	vecM0B64          = "eyJkZWx0YV9oZWFkX2hhc2giOiIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwIiwiZmlsZXMiOnsiYzIiOnsiYnl0ZXMiOjUyLCJjb3VudCI6MCwic2hhMjU2IjoiMjM5ZmQwMjNkMDgwMTQ1NzdkN2EzMmE4MWVmOTU1ZTNjMmE3NjVjZjdjYzRjMTc2NmQxZjM4ZDMzMzUyMzRlZSJ9LCJkcm9wLWNpZHIiOnsiYnl0ZXMiOjIxNSwiY291bnQiOjEsInNoYTI1NiI6IjcxODlmNmFmOWE0MjViODQ3YmQ4NGU5M2VjOWYxZmU4OGNmY2QxMWNiZWVhYTljZWM2MWI3YTYyN2ZiMWY5MDMifSwic2Nhbm5lciI6eyJieXRlcyI6MjE0LCJjb3VudCI6MSwic2hhMjU2IjoiN2I5Y2VlN2ExODMzMzhlMDgyMjk3MGU0N2RlOWM3MGRjYjNjY2NhMTczNWU3MTIxMWE2ZGYzMGMxNjVhN2I5ZiJ9LCJ0b3ItZXhpdCI6eyJieXRlcyI6NTgsImNvdW50IjowLCJzaGEyNTYiOiI2YTFmZWI0MjZhZDRkZjBjMTBmMmQ0MzVkMjFlYzA1OTQyYTYwZWY4MzNjZjIzYmU5M2M2OWRhZjljNzI3YjljIn0sIndlYmF0dGFjayI6eyJieXRlcyI6NTksImNvdW50IjowLCJzaGEyNTYiOiJmODU1Zjk0YWEzZTliNmM2MDI2YzEwMmZmNTFhOGFiNTIyNmQ3NzNhNWYxZTI4NWZlZWQ3YzBlYjM0NWIzMzI4In19LCJmb3JtYXQiOiJjcmlwYy1mZWVkLXYxIiwicHVia2V5X2lkIjoidGVzdCIsInNlcSI6MCwidXBkYXRlZF9hdCI6IjIwMjctMDEtMDFUMDA6MDA6MDBaIiwidmVyc2lvbiI6MX0="
	vecM0Sig          = "kawPRlMqcNqod/PH8ZnoipFyNW/PCLBIrbKrQ50TChyowrtMel8gfZVrzPL3HbU1hA1wptZRW9hdxOADlpTJAg=="
	vecMFB64          = "eyJkZWx0YV9oZWFkX2hhc2giOiJiMTVjOGMxZTk1NjhlYjY5MGFiM2IxNTY1NjU4MWJiZGRlNGU1YzZhNjUwODRlMWJjOWJhOTEyOGNiYTcwMTFkIiwiZmlsZXMiOnsiYzIiOnsiYnl0ZXMiOjUyLCJjb3VudCI6MCwic2hhMjU2IjoiMjM5ZmQwMjNkMDgwMTQ1NzdkN2EzMmE4MWVmOTU1ZTNjMmE3NjVjZjdjYzRjMTc2NmQxZjM4ZDMzMzUyMzRlZSJ9LCJkcm9wLWNpZHIiOnsiYnl0ZXMiOjIxNSwiY291bnQiOjEsInNoYTI1NiI6IjcxODlmNmFmOWE0MjViODQ3YmQ4NGU5M2VjOWYxZmU4OGNmY2QxMWNiZWVhYTljZWM2MWI3YTYyN2ZiMWY5MDMifSwic2Nhbm5lciI6eyJieXRlcyI6NTcsImNvdW50IjowLCJzaGEyNTYiOiIxNjMxY2QwYzBhMGUzNzM5NDFhMzkxMjljYWRjM2QzNDZmMTEyYTAzNGVlNWExYzg2ODQxOGQ3ZWI1MDllZTVjIn0sInRvci1leGl0Ijp7ImJ5dGVzIjo1OCwiY291bnQiOjAsInNoYTI1NiI6IjZhMWZlYjQyNmFkNGRmMGMxMGYyZDQzNWQyMWVjMDU5NDJhNjBlZjgzM2NmMjNiZTkzYzY5ZGFmOWM3MjdiOWMifSwid2ViYXR0YWNrIjp7ImJ5dGVzIjoyNTksImNvdW50IjoxLCJzaGEyNTYiOiJmZDNkNmM1ZGQ2ZjVjYjkyYTE5MDhiNDM3NDEyMDQxZGRlY2U2NzQzZjliZTE2M2RjN2I0YTFiMGFkOGZhNGNkIn19LCJmb3JtYXQiOiJjcmlwYy1mZWVkLXYxIiwicHVia2V5X2lkIjoidGVzdCIsInNlcSI6MiwidXBkYXRlZF9hdCI6IjIwMjctMDEtMDFUMDA6MDE6MDBaIiwidmVyc2lvbiI6MX0="
	vecMFSig          = "ZsQKct8YS4IchObYXfXBkrVNLiLf6Prv2GKWYn5ibg7/UkDd3rWWyWFMlMh51yLVvSfwjnc/ww9BzG3O6LUbDg=="
	vecCat0_c2        = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6ImMyIiwiY291bnQiOjAsImVudHJpZXMiOltdfQ=="
	vecCatF_c2        = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6ImMyIiwiY291bnQiOjAsImVudHJpZXMiOltdfQ=="
	vecCat0_drop_cidr = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6ImRyb3AtY2lkciIsImNvdW50IjoxLCJlbnRyaWVzIjpbeyJ2YWx1ZSI6IjE5Mi4wLjIuMC8yNCIsInNjb3JlIjo5NSwic291cmNlcyI6WyJzcGFtaGF1cy1kcm9wIl0sImV2aWRlbmNlIjoiZHJvcCBuZXQiLCJmaXJzdF9zZWVuIjoxNzk5OTk5NTAwLCJsYXN0X3NlZW4iOjE4MDAwMDAwMDAsImV4cGlyZXNfYXQiOjE4MDAwODY0MDB9XX0="
	vecCatF_drop_cidr = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6ImRyb3AtY2lkciIsImNvdW50IjoxLCJlbnRyaWVzIjpbeyJ2YWx1ZSI6IjE5Mi4wLjIuMC8yNCIsInNjb3JlIjo5NSwic291cmNlcyI6WyJzcGFtaGF1cy1kcm9wIl0sImV2aWRlbmNlIjoiZHJvcCBuZXQiLCJmaXJzdF9zZWVuIjoxNzk5OTk5NTAwLCJsYXN0X3NlZW4iOjE4MDAwMDAwMDAsImV4cGlyZXNfYXQiOjE4MDAwODY0MDB9XX0="
	vecCat0_scanner   = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6InNjYW5uZXIiLCJjb3VudCI6MSwiZW50cmllcyI6W3sidmFsdWUiOiIxOTguNTEuMTAwLjkiLCJzY29yZSI6NTgsInNvdXJjZXMiOlsiYmxvY2tsaXN0LXNzaCJdLCJldmlkZW5jZSI6InNzaCBicnV0ZSIsImZpcnN0X3NlZW4iOjE3OTk5OTk4MDAsImxhc3Rfc2VlbiI6MTgwMDAwMDAwMCwiZXhwaXJlc19hdCI6MTgwMDAwMzYwMH1dfQ=="
	vecCatF_scanner   = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6InNjYW5uZXIiLCJjb3VudCI6MCwiZW50cmllcyI6W119"
	vecCat0_tor_exit  = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6InRvci1leGl0IiwiY291bnQiOjAsImVudHJpZXMiOltdfQ=="
	vecCatF_tor_exit  = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6InRvci1leGl0IiwiY291bnQiOjAsImVudHJpZXMiOltdfQ=="
	vecCat0_webattack = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6IndlYmF0dGFjayIsImNvdW50IjowLCJlbnRyaWVzIjpbXX0="
	vecCatF_webattack = "eyJ2ZXJzaW9uIjoxLCJjYXRlZ29yeSI6IndlYmF0dGFjayIsImNvdW50IjoxLCJlbnRyaWVzIjpbeyJ2YWx1ZSI6IjIwMy4wLjExMy43NyIsInNjb3JlIjo4OCwic291cmNlcyI6WyJibG9ja2xpc3QtYXBhY2hlIiwic3ctdGhyZWF0cyJdLCJldmlkZW5jZSI6Ilx1NGVhNFx1NTNjOVx1OWE4Y1x1OGJjMVx1NmQ0Ylx1OGJkNSIsImZpcnN0X3NlZW4iOjE3OTk5OTk5MDAsImxhc3Rfc2VlbiI6MTgwMDAwMDAwMCwiZXhwaXJlc19hdCI6MTgwMDA4NjQwMH1dfQ=="
	vecRec1Seq        = int64(1)
	vecRec1Prev       = "0000000000000000000000000000000000000000000000000000000000000000"
	vecRec1Hash       = "7b7a1060138f1d64662020bff1cdf8dd9604907f21f52f3e25dff109c489d079"
	vecRec1Payload    = "eyJjYXQiOiJ3ZWJhdHRhY2siLCJlbnRyeSI6eyJldmlkZW5jZSI6Ilx1NGVhNFx1NTNjOVx1OWE4Y1x1OGJjMVx1NmQ0Ylx1OGJkNSIsImV4cGlyZXNfYXQiOjE4MDAwODY0MDAsImZpcnN0X3NlZW4iOjE3OTk5OTk5MDAsImxhc3Rfc2VlbiI6MTgwMDAwMDAwMCwic2NvcmUiOjg4LCJzb3VyY2VzIjpbImJsb2NrbGlzdC1hcGFjaGUiLCJzdy10aHJlYXRzIl0sInZhbHVlIjoiMjAzLjAuMTEzLjc3In0sIm9wIjoidXBzZXJ0Iiwic2VxIjoxLCJ2YWx1ZSI6IjIwMy4wLjExMy43NyJ9"
	vecRec2Seq        = int64(2)
	vecRec2Prev       = "7b7a1060138f1d64662020bff1cdf8dd9604907f21f52f3e25dff109c489d079"
	vecRec2Hash       = "b15c8c1e9568eb690ab3b15656581bbdde4e5c6a65084e1bc9ba9128cba7011d"
	vecRec2Payload    = "eyJjYXQiOiJzY2FubmVyIiwib3AiOiJkZWwiLCJzZXEiOjIsInZhbHVlIjoiMTk4LjUxLjEwMC45In0="
)

func TestCRIPCSyncPythonSignedVectorsAndDeltaChain(t *testing.T) {
	dataDir := t.TempDir()
	origDataDir := DataDir
	DataDir = dataDir
	t.Cleanup(func() { DataDir = origDataDir })

	b64dec := func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	rec1Payload := b64dec(vecRec1Payload)
	rec2Payload := b64dec(vecRec2Payload)

	var mu sync.Mutex
	stage := 0 // 0: head seq0; 1: head seq2 + 正常增量; 2: 坏链头签名; 3: 坏增量哈希; 4: 409 reset 触发全量回退

	type recOut struct {
		Seq      int64  `json:"seq"`
		PrevHash string `json:"prev_hash"`
		Hash     string `json:"hash"`
		Payload  string `json:"payload"`
	}
	mkRecords := func(tamper bool) []recOut {
		p2 := rec2Payload
		if tamper {
			p2 = strings.Replace(p2, "del", "ups", 1) // 改变原文一个字节即可破坏 sha256 链
		}
		return []recOut{
			{vecRec1Seq, vecRec1Prev, vecRec1Hash, rec1Payload},
			{vecRec2Seq, vecRec2Prev, vecRec2Hash, p2},
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := stage
		mu.Unlock()
		switch {
		case r.URL.Path == "/feed/v1/delta_head.json":
			if st == 0 {
				_, _ = w.Write([]byte(vecH0Raw))
			} else {
				_, _ = w.Write([]byte(vecHNRaw))
			}
		case r.URL.Path == "/feed/v1/delta_head.sig":
			if st == 2 {
				_, _ = w.Write([]byte("AAAA"))
			} else if st == 0 {
				_, _ = w.Write([]byte(vecH0Sig + "\n"))
			} else {
				_, _ = w.Write([]byte(vecHNSig + "\n"))
			}
		case r.URL.Path == "/feed/v1/manifest.json":
			if st == 0 {
				_, _ = w.Write([]byte(b64dec(vecM0B64)))
			} else {
				_, _ = w.Write([]byte(b64dec(vecMFB64)))
			}
		case r.URL.Path == "/feed/v1/manifest.sig":
			if st == 0 {
				_, _ = w.Write([]byte(vecM0Sig + "\n"))
			} else {
				_, _ = w.Write([]byte(vecMFSig + "\n"))
			}
		case strings.HasPrefix(r.URL.Path, "/feed/v1/") && strings.HasSuffix(r.URL.Path, ".json"):
			cat := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/feed/v1/"), ".json")
			if st == 4 {
				switch cat {
				case "webattack":
					_, _ = w.Write([]byte(b64dec(vecCatF_webattack)))
				case "drop-cidr":
					_, _ = w.Write([]byte(b64dec(vecCatF_drop_cidr)))
				case "c2":
					_, _ = w.Write([]byte(b64dec(vecCatF_c2)))
				case "scanner":
					_, _ = w.Write([]byte(b64dec(vecCatF_scanner)))
				case "tor-exit":
					_, _ = w.Write([]byte(b64dec(vecCatF_tor_exit)))
				}
				return
			}
			switch cat {
			case "webattack":
				_, _ = w.Write([]byte(b64dec(vecCat0_webattack)))
			case "drop-cidr":
				_, _ = w.Write([]byte(b64dec(vecCat0_drop_cidr)))
			case "c2":
				_, _ = w.Write([]byte(b64dec(vecCat0_c2)))
			case "scanner":
				_, _ = w.Write([]byte(b64dec(vecCat0_scanner)))
			case "tor-exit":
				_, _ = w.Write([]byte(b64dec(vecCat0_tor_exit)))
			}
		case r.URL.Path == "/api/delta":
			if st == 4 {
				w.WriteHeader(409)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": false, "reset": true, "min_seq": 99})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"ok": true, "from_seq": 0, "next_seq": vecRec2Seq, "latest_seq": vecRec2Seq, "min_seq": 0, "partial": false,
				"records": mkRecords(st == 3),
			})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	cfg := DefaultCRIPCConfig()
	cfg.Enabled = true
	cfg.FeedURL = srv.URL
	cfg.PubKeyHex = vecPubHex

	m := &CRIPCManager{
		trigger:    make(chan struct{}, 1),
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1) 冷启动全量引导（Python 真实 Ed25519 签名验证 + 分类 sha256 校验）
	if err := m.SyncNow(ctx, cfg); err != nil {
		t.Fatalf("全量引导失败: %v", err)
	}
	snap := m.snapshot.Load()
	if snap == nil || snap.Seq != 0 {
		t.Fatalf("全量快照 seq 应为 0，实际 %+v", snap)
	}
	if got := snap.match(netip.MustParseAddr("192.0.2.55"), 1800000100); len(got) != 1 || got[0].Category != "drop-cidr" {
		t.Fatalf("引导后 DROP CIDR 匹配失败: %+v", got)
	}
	if st, err := os.Stat(filepath.Join(dataDir, "cripc_snapshot.json.gz")); err != nil || st.Size() == 0 {
		t.Fatalf("快照 gzip 缓存未落盘: %v", err)
	}

	// 2) 切到 seq=2，增量同步（跨语言哈希链：Python \uXXXX 转义 JSON 原文 → Go sha256 校验）
	mu.Lock()
	stage = 1
	mu.Unlock()
	if err := m.SyncNow(ctx, cfg); err != nil {
		t.Fatalf("增量同步失败: %v", err)
	}
	snap = m.snapshot.Load()
	if snap.Seq != vecRec2Seq || snap.HeadHash != vecRec2Hash {
		t.Fatalf("增量后链头不符: seq=%d hash=%s", snap.Seq, snap.HeadHash)
	}
	// 203.0.113.77 被 upsert，198.51.100.9 被 del
	wa := snap.match(netip.MustParseAddr("203.0.113.77"), 1800000100)
	foundWA := false
	for _, r := range wa {
		if r.Category == "webattack" && r.Score == 88 {
			foundWA = true
		}
	}
	if !foundWA {
		t.Fatalf("增量 upsert 未生效: %+v", wa)
	}
	if gotDel := snap.match(netip.MustParseAddr("198.51.100.9"), 1800000100); len(gotDel) != 0 {
		t.Fatalf("增量 del 未生效: %+v", gotDel)
	}
	// 未变更的 drop-cidr 存续保留
	if gotKeep := snap.match(netip.MustParseAddr("192.0.2.10"), 1800000100); len(gotKeep) != 1 {
		t.Fatalf("未变更条目在增量合并中丢失: %+v", gotKeep)
	}

	// 3) 坏链头签名必须被拒绝且不污染内存快照
	mu.Lock()
	stage = 2
	mu.Unlock()
	if err := m.SyncNow(ctx, cfg); err == nil {
		t.Fatal("伪造 delta_head 签名竟然通过了验证！")
	}
	if m.snapshot.Load().Seq != vecRec2Seq {
		t.Fatal("坏签名更新失败后原快照不应被修改")
	}

	// 4) 坏增量哈希链必须被拒绝且不污染内存快照（先将本地退回到 seq=0 强制走增量拉取分支）
	mu.Lock()
	stage = 3
	mu.Unlock()
	m.snapshot.Store(buildCRIPCSnapshot(0, CRIPCGenesisHash, map[string]CRIPCEntry{}))
	if err := m.SyncNow(ctx, cfg); err == nil {
		t.Fatal("被篡改 payload 的哈希链竟然通过了验证！")
	}
	if m.snapshot.Load().Seq != 0 {
		t.Fatal("坏哈希链更新失败后原快照不应被修改")
	}
	// 恢复有效快照以便后续 409 回退断言基准一致
	mu.Lock()
	stage = 1
	mu.Unlock()
	if err := m.SyncNow(ctx, cfg); err != nil {
		t.Fatalf("恢复 seq=%d 快照失败: %v", vecRec2Seq, err)
	}

	// 5) 409 reset 自动回退全量引导（manifest seq=2 精确 sha256 与签名）
	mu.Lock()
	stage = 4
	mu.Unlock()
	// 强制本地停在 seq=1（且 min_seq=0 允许尝试增量 → 服务端 409 reset）
	m.snapshot.Store(buildCRIPCSnapshot(1, vecRec1Hash, snap.Items))
	if err := m.SyncNow(ctx, cfg); err != nil {
		t.Fatalf("409 回退全量引导失败: %v", err)
	}
	if m.snapshot.Load().Seq != vecRec2Seq {
		t.Fatalf("409 回退后 seq 应为 %d，实际 %d", vecRec2Seq, m.snapshot.Load().Seq)
	}

	// 6) 从磁盘 gzip 缓存恢复（模拟 kwafd 重启）
	m2 := &CRIPCManager{}
	loaded, err := m2.loadCache(cripcCachePath())
	if err != nil || loaded == nil {
		t.Fatalf("重启后缓存加载失败: %v", err)
	}
	if loaded.Seq != vecRec2Seq {
		t.Fatalf("缓存恢复 seq 错误: %d", loaded.Seq)
	}
}
