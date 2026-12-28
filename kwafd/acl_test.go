package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestACLNormalizeAndMatch(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BlockCIDRs = []string{"45.137.0.0/24", " 1.2.3.4 ", "1.2.3.4"}
	cfg.BlockMethods = []string{"trace", "TRACK", "bad method!"}
	cfg.BlockURIs = []string{" /.env ", "", "/.git/"}
	cfg.BlockUAs = []string{"Python-Requests"}
	cfg.AllowURIs = []string{"/api/pay/callback", "/hook/*"}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if len(cfg.BlockCIDRs) != 2 {
		t.Fatalf("BlockCIDRs dedupe failed: %v", cfg.BlockCIDRs)
	}
	if len(cfg.BlockMethods) != 2 || cfg.BlockMethods[0] != "TRACE" || cfg.BlockMethods[1] != "TRACK" {
		t.Fatalf("BlockMethods normalize failed: %v", cfg.BlockMethods)
	}

	bp, err := compilePrefixes(cfg.BlockCIDRs)
	if err != nil {
		t.Fatal(err)
	}
	if !ipAllowedByPrefixes("45.137.0.99", bp) || ipAllowedByPrefixes("45.138.0.1", bp) {
		t.Fatal("BlockCIDRs prefix match failed")
	}

	if matchAllowPath("/api/pay/callback/v2", cfg.AllowURIs) == "" {
		t.Fatal("AllowURI exact child should match")
	}
	if matchAllowPath("/api/pay/callback2", cfg.AllowURIs) != "" {
		t.Fatal("AllowURI must not match partial segment name")
	}
	if matchAllowPath("/hook/github", cfg.AllowURIs) == "" {
		t.Fatal("AllowURI wildcard should match")
	}
	if matchSubstrFold("Mozilla Python-Requests/2.31", cfg.BlockUAs) != "python-requests" {
		t.Fatal("matchSubstrFold UA failed")
	}
	if matchSubstrFold("/App/.ENV", cfg.BlockURIs) != "/.env" {
		t.Fatal("matchSubstrFold URI failed")
	}

	bad := DefaultConfig()
	bad.BlockCIDRs = []string{"not-an-ip/99"}
	if err := bad.Normalize(); err == nil {
		t.Fatal("expected invalid block_cidrs to fail Normalize")
	}
}

func TestBanRemoveByTypeAndQueryKW(t *testing.T) {
	dir := t.TempDir()
	bm := NewBanManager(filepath.Join(dir, "bans.json"))
	bm.Add("203.0.113.1", 600, "manual test", "manual")
	bm.Add("203.0.113.2", 600, "cc test", "cc")
	bm.Add("203.0.113.3", 600, "auto test", "autoban")
	if n := bm.RemoveByType("auto"); n != 2 {
		t.Fatalf("expected 2 auto removed, got %d", n)
	}
	if len(bm.List()) != 1 {
		t.Fatal("manual ban should be preserved")
	}

	el := &EventLog{
		ring: make([]SecurityEvent, 10), cap: 10, count: 3, head: 3,
		st: StatsSnapshot{TopIPs: map[string]int{}, TopRules: map[int]int{}, Hourly: map[string]int{}},
	}
	el.ring[0] = SecurityEvent{ID: 1, IP: "1.1.1.1", URI: "/index.php?id=1", RuleMsgCN: "SQL 注入攻击", Action: "observe", Time: time.Now().Format("15:04:05")}
	el.ring[1] = SecurityEvent{ID: 2, IP: "8.8.8.8", URI: "/robots.txt", RuleMsgCN: "正常访问", Action: "observe"}
	el.ring[2] = SecurityEvent{ID: 3, IP: "9.9.9.9", URI: "/wp-login.php", RuleMsgCN: "登录爆破", Action: "ban"}
	if got := el.Query(10, "", "", "", "sql 注入"); len(got) != 1 || got[0].IP != "1.1.1.1" {
		t.Fatalf("Query kw filter failed: %+v", got)
	}
	if got := el.Query(10, "", "ban", "", "wp-login"); len(got) != 1 || got[0].IP != "9.9.9.9" {
		t.Fatalf("Query kw+action filter failed: %+v", got)
	}
}


func TestBanAddExpirySemantics(t *testing.T) {
	dir := t.TempDir()
	bm := &BanManager{items: map[string]*BanEntry{}, path: filepath.Join(dir, "bans.json")}
	now := time.Now().Unix()
	e := bm.Add("203.0.113.10", 120, "timed", "manual")
	if e == nil || e.ExpiresAt < now+115 || e.ExpiresAt > now+125 {
		t.Fatalf("new timed ban ExpiresAt wrong: %+v", e)
	}
	bm.Add("203.0.113.10", 0, "perm", "manual")
	if bm.items["203.0.113.10"].ExpiresAt != 0 {
		t.Fatal("expected permanent upgrade to stick")
	}
	bm.Add("203.0.113.10", 120, "timed", "auto")
	if bm.items["203.0.113.10"].ExpiresAt != 0 {
		t.Fatal("existing permanent ban must not be shortened")
	}
	bm.items["203.0.113.11"] = &BanEntry{IP: "203.0.113.11", ExpiresAt: now - 10, CreatedAt: now - 100}
	bm.Add("203.0.113.11", 60, "refresh", "cc")
	if bm.items["203.0.113.11"].ExpiresAt < now+55 {
		t.Fatal("expired ban refresh failed")
	}
}


func TestSafeNewSimRequestRawSpaces(t *testing.T) {
	req, err := safeNewSimRequest("GET", "/index.php?id=1' UNION SELECT user(),password FROM users--", "")
	if err != nil || req == nil {
		t.Fatalf("safeNewSimRequest failed: %v", err)
	}
	if !strings.Contains(req.RequestURI, "%20UNION%20") {
		t.Fatalf("expected escaped spaces in RequestURI, got %s", req.RequestURI)
	}
}
