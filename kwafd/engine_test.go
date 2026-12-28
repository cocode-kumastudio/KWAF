package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectMatchesFiltersNoLog(t *testing.T) {
	cfg := DefaultConfig()
	box, err := buildWAFBox(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx := box.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("1.2.3.4", 12345, "127.0.0.1", 80)
	tx.ProcessURI("/?x=%27%20UNION%20ALL%20SELECT%201%2C2%2C3--", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "kwaf.cherry3.cn")
	tx.ProcessRequestHeaders()
	_, err = tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	matches := collectMatches(tx, nil)
	for _, m := range matches {
		if m.RuleID == 920013 || m.RuleID == 942013 || m.RuleID == 901100 || m.Msg == "" {
			t.Fatalf("control/nolog rule leaked into matches: %+v", matches)
		}
	}
	if len(matches) == 0 {
		t.Fatal("expected real SQLi rules in matches")
	}
}

func TestEventLogLoadRecent(t *testing.T) {
	logDir := t.TempDir()
	dataDir := t.TempDir()
	el := &EventLog{ring: make([]SecurityEvent, 100), cap: 100}
	_ = el
	path := filepath.Join(logDir, "events.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		b, _ := json.Marshal(SecurityEvent{ID: int64(i), RuleID: 942100 + i, IP: "1.2.3.4"})
		f.Write(append(b, '\n'))
	}
	f.Close()

	full := NewEventLog(logDir, dataDir)
	if full.count != 3 || full.nextID != 3 || full.head != 3 {
		t.Fatalf("loadRecent mismatch: count=%d nextID=%d head=%d", full.count, full.nextID, full.head)
	}
	got := full.Query(2, "", "", "")
	if len(got) != 2 || got[0].ID != 3 || got[1].ID != 2 {
		t.Fatalf("Query order after loadRecent wrong: %+v", got)
	}
}

func TestLoadRecentCleansNoiseAndLoopback(t *testing.T) {
	logDir := t.TempDir()
	dataDir := t.TempDir()
	path := filepath.Join(logDir, "events.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	samples := []SecurityEvent{
		{ID: 1, IP: "1.2.3.4", Action: "log", Category: "web", RuleID: 920013, RuleIDs: []int{920013, 930013, 941010}},
		{ID: 2, IP: "127.0.0.3", Action: "log", Category: "web", RuleID: 920013, RuleMsg: ""},
		{ID: 3, IP: "5.6.7.8", Action: "observe", Category: "web", RuleID: 949110, RuleIDs: []int{949110, 942100}, RuleMsg: "Inbound Anomaly Score Exceeded (Total Score: 15)"},
	}
	for _, s := range samples {
		b, _ := json.Marshal(s)
		f.Write(append(b, '\n'))
	}
	f.Close()

	el := NewEventLog(logDir, dataDir)
	if el.count != 1 {
		t.Fatalf("expected only 1 clean event, got %d", el.count)
	}
	snap := el.Snapshot()
	topIPs := snap["top_ips"].([]KVCount)
	if len(topIPs) != 1 || topIPs[0].Key != "5.6.7.8" {
		t.Fatalf("unexpected top_ips: %+v", topIPs)
	}
	topRules := snap["top_rules"].([]RuleCount)
	for _, r := range topRules {
		if isNoiseRuleID(r.RuleID) {
			t.Fatalf("noise rule in top_rules: %+v", r)
		}
	}
	evs := el.Query(10, "", "", "")
	if evs[0].RuleMsgCN != "SQL 注入" {
		t.Fatalf("expected concise sub-rule category label, got %+v", evs[0])
	}
}

func TestNoiseRuleClassification(t *testing.T) {
	for _, id := range []int{920013, 930013, 941013, 942013, 901100, 941010} {
		if !isNoiseRuleID(id) {
			t.Fatalf("expected %d to be noise rule", id)
		}
	}
	for _, id := range []int{942100, 942190, 941100, 949110} {
		if isNoiseRuleID(id) {
			t.Fatalf("expected %d to be real rule", id)
		}
	}
}
