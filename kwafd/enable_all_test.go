package main

import (
	"errors"
	"testing"
)

func TestBuildEnableAllConfig(t *testing.T) {
	base := DefaultConfig()
	if base.Sites == nil {
		base.Sites = map[string]*SiteConfig{}
	}
	base.ProxyEnabled = false
	base.UpstreamHTTPPort = 18080
	base.Sites["already"] = &SiteConfig{Name: "already", Mode: "off", UpstreamHTTP: "http://127.0.0.1:19999"}
	base.Sites["keep"] = &SiteConfig{Name: "keep", Mode: "block"}

	syncFn := func(name string) (*SiteConfig, error) {
		switch name {
		case "bad_site":
			return nil, errors.New("未找到站点 vhost")
		case "nil_site":
			return nil, nil
		default:
			return &SiteConfig{Name: name, Domains: []string{name + ".example.com"}}, nil
		}
	}

	next, enabled, skipped, err := buildEnableAllConfig(base, []string{"a.example.com", "already", "bad_site", "a.example.com", "  ", "nil_site"}, "block", syncFn)
	// 注意 "a.example.com" 含点号合法但 enabled 里按去重处理；此处坏站点只在无历史记录时进 skipped
	if err != nil {
		t.Fatalf("buildEnableAllConfig err: %v", err)
	}
	if len(enabled) != 2 { // a.example.com, already
		t.Fatalf("expected 2 enabled, got %v (skipped=%+v)", enabled, skipped)
	}
	if len(skipped) != 2 {
		t.Fatalf("expected 2 skipped, got %+v", skipped)
	}
	if !next.ProxyEnabled {
		t.Fatal("expected ProxyEnabled=true")
	}
	if next.Sites["a.example.com"].Mode != "block" {
		t.Fatal("mode not applied")
	}
	if next.Sites["already"].UpstreamHTTP != "http://127.0.0.1:19999" {
		t.Fatalf("existing UpstreamHTTP should be preserved, got %q", next.Sites["already"].UpstreamHTTP)
	}
	// 原配置不被污染
	if base.ProxyEnabled || base.Sites["already"].Mode != "off" {
		t.Fatal("base config mutated")
	}

	// 全部失败时报错
	_, _, _, err = buildEnableAllConfig(base, []string{"bad_site"}, "block", syncFn)
	if err == nil {
		t.Fatal("expected error when all sites fail")
	}
	// 非法 mode 回退 block；已有历史记录但 sync 失败时仍保留并更新 mode
	next2, enabled2, _, err := buildEnableAllConfig(base, []string{"already", "keep"}, "bogus", syncFn)
	if err != nil || len(enabled2) != 2 {
		t.Fatalf("expected 2 enabled with existing fallback, got %v err=%v", enabled2, err)
	}
	for _, n := range []string{"already", "keep"} {
		if next2.Sites[n].Mode != "block" {
			t.Fatalf("site %s expected fallback block mode, got %s", n, next2.Sites[n].Mode)
		}
	}
}
