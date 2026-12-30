package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCRSTuningConfigNormalize(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.CRSParanoiaLevel != 1 || len(cfg.CRSDisabledRules) != 0 {
		t.Fatalf("unexpected default CRS tuning: %+v", cfg)
	}
	cfg.CRSParanoiaLevel = 9
	cfg.CRSDisabledRules = []int{942100, 0, -5, 1000000, 942100, 930130}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("normalize failed: %v", err)
	}
	if cfg.CRSParanoiaLevel != 1 {
		t.Fatalf("expected out-of-range paranoia level reset to 1, got %d", cfg.CRSParanoiaLevel)
	}
	if len(cfg.CRSDisabledRules) != 2 || cfg.CRSDisabledRules[0] != 930130 || cfg.CRSDisabledRules[1] != 942100 {
		t.Fatalf("unexpected normalized disabled rules: %v", cfg.CRSDisabledRules)
	}

	next, err := mergeConfigJSON(cfg, []byte(`{"crs_paranoia_level":2,"crs_disabled_rules":[941100,942100]}`))
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	if next.CRSParanoiaLevel != 2 || len(next.CRSDisabledRules) != 2 {
		t.Fatalf("merge did not apply CRS tuning fields: %+v", next)
	}
}

func TestUpstreamAndTrustedProxyValidation(t *testing.T) {
	base := DefaultConfig()
	if _, err := mergeConfigJSON(base, []byte(`{"trusted_proxies":["not-an-ip"]}`)); err == nil {
		t.Fatal("expected invalid trusted_proxies to be rejected")
	}
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caFile, []byte("test-ca-pem"), 0644); err != nil {
		t.Fatal(err)
	}
	next, err := mergeConfigJSON(base, []byte(`{"trusted_proxies":["10.0.0.0/8","1.2.3.4"],"upstream_tls_insecure":true,"upstream_ca_file":"`+caFile+`"}`))
	if err != nil {
		t.Fatalf("expected valid trusted_proxies and ca_file to pass, got %v", err)
	}
	if len(next.TrustedProxies) != 2 || !next.UpstreamTLSInsecure || next.UpstreamCAFile != caFile {
		t.Fatalf("unexpected upstream/proxy config: %+v", next)
	}
	if _, err := mergeConfigJSON(base, []byte(`{"upstream_ca_file":"/nonexistent/path/kwaf-missing-ca.pem"}`)); err == nil {
		t.Fatal("expected missing upstream_ca_file to be rejected")
	}
}

func TestSelectPrimaryBlockRule(t *testing.T) {
	matches := []RuleMatch{
		{RuleID: 949110, Msg: "Inbound Anomaly Score Exceeded (Total Score: 5)"},
		{RuleID: 930130, Msg: "Restricted file access attempt"},
	}
	rid, msg := selectPrimaryBlockRule(949110, matches)
	if rid != 930130 || msg != "Restricted file access attempt" {
		t.Fatalf("expected sub-rule attribution, got rid=%d msg=%q", rid, msg)
	}
	// 普通规则直接阻断时不改变原规则 ID
	rid2, _ := selectPrimaryBlockRule(942100, []RuleMatch{{RuleID: 942100, Msg: "SQLi"}})
	if rid2 != 942100 {
		t.Fatalf("expected direct rule id preserved, got %d", rid2)
	}
	// 只有汇总规则本身（自定义补丁无其它命中）时回退保留原 ID
	rid3, msg3 := selectPrimaryBlockRule(949110, []RuleMatch{{RuleID: 949110, Msg: "Inbound Anomaly Score Exceeded (Total Score: 10)"}})
	if rid3 != 949110 || !strings.Contains(msg3, "Anomaly Score") {
		t.Fatalf("expected fallback to eval rule, got %d %q", rid3, msg3)
	}
}

func TestCRSParanoiaAndDisabledRulesCompile(t *testing.T) {
	if st, err := os.Stat(filepath.Join(CRSDir, "rules")); err != nil || !st.IsDir() {
		t.Skipf("CRS rules directory not available: %s", CRSDir)
	}
	base := DefaultConfig()
	base.CRSDisabledRules = []int{}
	if err := base.Normalize(); err != nil {
		t.Fatal(err)
	}
	baseBox, err := buildWAFBox(base, nil)
	if err != nil {
		t.Fatalf("baseline CRS build failed: %v", err)
	}
	req1 := httptest.NewRequest("GET", "/.env", nil)
	req1.Host = "shop.example.com"
	res1, err := inspectWithBox(baseBox, req1, 1048576)
	if err != nil {
		t.Fatal(err)
	}
	found930130 := false
	for _, m := range res1.matches {
		if m.RuleID == 930130 {
			found930130 = true
		}
	}
	res1.Close()

	disabled := DefaultConfig()
	disabled.CRSParanoiaLevel = 2
	disabled.CRSDisabledRules = []int{930130}
	if err := disabled.Normalize(); err != nil {
		t.Fatal(err)
	}
	disBox, err := buildWAFBox(disabled, nil)
	if err != nil {
		t.Fatalf("CRS build with paranoia=2 and disabled rule failed: %v", err)
	}
	req2 := httptest.NewRequest("GET", "/.env", nil)
	req2.Host = "shop.example.com"
	res2, err := inspectWithBox(disBox, req2, 1048576)
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Close()
	for _, m := range res2.matches {
		if m.RuleID == 930130 {
			t.Fatalf("rule 930130 should be removed when in CRSDisabledRules, matches=%+v", res2.matches)
		}
	}
	if !found930130 {
		t.Log("note: baseline /.env did not match 930130 on this CRS version (still verified removal compiles cleanly)")
	}
}
