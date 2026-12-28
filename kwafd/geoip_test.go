package main

import "testing"

func TestGeoLookupAndLabels(t *testing.T) {
	g := NewGeoLocator(GeoMMDBPath)
	if !g.Ready() {
		t.Skip("GeoIP MMDB not available in test environment")
	}
	defer g.Close()

	us := g.Lookup("8.8.8.8")
	if us.CountryCode != "US" || us.Country != "美国" || us.Lat == 0 || us.Lon == 0 {
		t.Fatalf("US lookup failed: %+v", us)
	}
	hk := g.Lookup("103.117.121.56")
	if hk.CountryCode != "HK" || hk.Country != "中国香港" || hk.Label != "中国香港" {
		t.Fatalf("HK label should be normalized to 中国香港, got: %+v", hk)
	}
	loop := g.Lookup("127.0.0.1")
	if loop.Label != "本机回环" {
		t.Fatalf("loopback label wrong: %+v", loop)
	}

	cn := g.Lookup("114.114.114.114")
	if cn.CountryCode != "CN" || cn.Country != "中国" {
		t.Fatalf("CN lookup failed: %+v", cn)
	}
}

func TestConfigGeoAndAutoBanNormalize(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AutoBanThreshold = -5
	cfg.AutoBanWindowSec = 1
	cfg.AutoBanSec = 10
	cfg.BlockCountries = []string{"us", " US ", "bad", "cn", ""}
	cfg.ServerLabel = ""
	cfg.ServerLat, cfg.ServerLon = 0, 0
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	if cfg.AutoBanThreshold != 12 || cfg.AutoBanWindowSec != 60 || cfg.AutoBanSec != 3600 {
		t.Fatalf("AutoBan defaults not normalized: %+v", cfg)
	}
	if len(cfg.BlockCountries) != 2 || cfg.BlockCountries[0] != "US" || cfg.BlockCountries[1] != "CN" {
		t.Fatalf("BlockCountries clean failed: %v", cfg.BlockCountries)
	}
	if cfg.ServerLabel != "中国香港" || cfg.ServerLat != 22.2783 {
		t.Fatalf("Server location defaults wrong: %+v", cfg)
	}
}

func TestTrackerReset(t *testing.T) {
	bt := NewBruteTracker()
	for i := 0; i < 3; i++ {
		bt.Record("ab|1.2.3.4", 60)
	}
	bt.Reset("ab|1.2.3.4")
	if got := bt.Record("ab|1.2.3.4", 60); got != 1 {
		t.Fatalf("expected count 1 after reset, got %d", got)
	}
}
