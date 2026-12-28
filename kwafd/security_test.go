package main

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestValidateVirtualPatchRule(t *testing.T) {
	valid := []string{
		`SecRule REQUEST_URI "@contains admin" "id:10001,phase:1,deny,status:403"`,
		"SecAction \"id:10002,phase:1,pass,nolog\"",
	}
	for _, r := range valid {
		if err := validateVirtualPatchRule(r); err != nil {
			t.Fatalf("expected valid rule, got %v: %s", err, r)
		}
	}
	invalid := []string{
		"Include /etc/passwd",
		"SecRuleEngine Off",
		"SecRule REQUEST_URI \"@rx .\" \"id:1\"\nInclude /www/server/kwaf/crs/crs-setup.conf",
		"",
	}
	for _, r := range invalid {
		if err := validateVirtualPatchRule(r); err == nil {
			t.Fatalf("expected invalid rule: %s", r)
		}
	}
}

func TestClientIPTrustedProxy(t *testing.T) {
	a := &App{
		trustedPrefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Forwarded-For", "8.8.8.8, 127.0.0.1")
	if got := a.clientIP(req); got != "8.8.8.8" {
		t.Fatalf("expected 8.8.8.8, got %s", got)
	}
	req.Header.Set("X-Forwarded-For", "8.8.8.8, 1.2.3.4")
	if got := a.clientIP(req); got != "1.2.3.4" {
		t.Fatalf("expected 1.2.3.4, got %s", got)
	}
	req.RemoteAddr = "203.0.113.9:54321"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := a.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("expected direct IP, got %s", got)
	}
}
