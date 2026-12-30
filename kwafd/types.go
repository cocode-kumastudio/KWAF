package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	// DefaultConfigPath 与 CustomRulesDir 定义为包级变量以便单元测试重定向到临时目录，生产环境值不变
	DefaultConfigPath = "/www/server/kwaf/config.json"
	CustomRulesDir    = "/www/server/kwaf/rules/custom"
)

const (
	CRSDir       = "/www/server/kwaf/crs"
	DataDir      = "/www/server/kwaf/data"
	LogDir       = "/www/server/kwaf/logs"
	BackupDir    = "/www/server/kwaf/backups"
	VhostDir     = "/www/server/panel/vhost/nginx"
	SocketPath   = "/run/kwaf/kwafd.sock"
	KWAFDVersion = "26.0.0"
)

type SiteConfig struct {
	Name          string   `json:"name"`
	Domains       []string `json:"domains"`
	Mode          string   `json:"mode"`
	VhostFile     string   `json:"vhost_file"`
	SSLCert       string   `json:"ssl_cert"`
	SSLKey        string   `json:"ssl_key"`
	HasHTTPS      bool     `json:"has_https"`
	UpstreamHTTP  string   `json:"upstream_http,omitempty"`
	UpstreamHTTPS string   `json:"upstream_https,omitempty"`
}

type VirtualPatch struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	CVE      string `json:"cve"`
	CMS      string `json:"cms"`
	Severity string `json:"severity"`
	Enabled  bool   `json:"enabled"`
	Action   string `json:"action"`
	Rule     string `json:"rule"`
	Note     string `json:"note"`
}

type Config struct {
	ProxyEnabled        bool                   `json:"proxy_enabled"`
	NginxManaged        bool                   `json:"nginx_managed"`
	ManualBypass        bool                   `json:"manual_bypass"`                // 一键临时直通 Nginx 或看门狗应急旁路状态（Nginx 直接监听 80/443）
	SkipPrecheckOnce    bool                   `json:"skip_precheck_once,omitempty"` // 单次强制跳过规则更新回放预检（保存前自动清除，不落盘）
	HTTPListen          string                 `json:"http_listen"`
	HTTPSListen         string                 `json:"https_listen"`
	UpstreamHTTP        string                 `json:"upstream_http"`
	UpstreamHTTPS       string                 `json:"upstream_https"`
	UpstreamHTTPPort    int                    `json:"upstream_http_port"`
	UpstreamHTTPSPort   int                    `json:"upstream_https_port"`
	UpstreamTLSInsecure bool                   `json:"upstream_tls_insecure"`
	UpstreamCAFile      string                 `json:"upstream_ca_file"`
	TrustedProxies      []string               `json:"trusted_proxies"`
	BodyLimitBytes      int64                  `json:"body_limit_bytes"`
	CRSParanoiaLevel    int                    `json:"crs_paranoia_level"`
	CRSDisabledRules    []int                  `json:"crs_disabled_rules"`
	WebBlockStatus      int                    `json:"web_block_status"`
	CCEnabled           bool                   `json:"cc_enabled"`
	CCMaxRequests       int                    `json:"cc_max_requests"`
	CCWindowSec         int                    `json:"cc_window_sec"`
	CCAction            string                 `json:"cc_action"`
	CCBanSec            int                    `json:"cc_ban_sec"`
	CCPerURIEnabled     bool                   `json:"cc_per_uri_enabled"`
	CCPerURIMax         int                    `json:"cc_per_uri_max"`
	BruteEnabled        bool                   `json:"brute_enabled"`
	BrutePaths          []string               `json:"brute_paths"`
	BruteMaxFail        int                    `json:"brute_max_fail"`
	BruteWindowSec      int                    `json:"brute_window_sec"`
	BruteBanSec         int                    `json:"brute_ban_sec"`
	BruteStatusCodes    []int                  `json:"brute_status_codes"`
	BruteBodyKeywords   []string               `json:"brute_body_keywords"`
	ScannerBlock        bool                   `json:"scanner_block"`
	AutoBanEnabled      bool                   `json:"auto_ban_enabled"`
	AutoBanThreshold    int                    `json:"auto_ban_threshold"`
	AutoBanWindowSec    int                    `json:"auto_ban_window_sec"`
	AutoBanSec          int                    `json:"auto_ban_sec"`
	ChinaOnly           bool                   `json:"china_only"`
	BlockCountries      []string               `json:"block_countries"`
	BlockEmptyUA        bool                   `json:"block_empty_ua"`
	BlockCIDRs          []string               `json:"block_cidrs"`
	BlockURIs           []string               `json:"block_uris"`
	AllowURIs           []string               `json:"allow_uris"`
	BlockUAs            []string               `json:"block_uas"`
	BlockMethods        []string               `json:"block_methods"`
	ServerLabel         string                 `json:"server_label"`
	ServerLat           float64                `json:"server_lat"`
	ServerLon           float64                `json:"server_lon"`
	Whitelist           []string               `json:"whitelist"`
	BanDefaultSec       int                    `json:"ban_default_sec"`
	Sites               map[string]*SiteConfig `json:"sites"`
	VirtualPatches      []VirtualPatch         `json:"virtual_patches"`
	Advanced            AdvancedConfig         `json:"advanced"`
}

func DefaultConfig() *Config {
	return &Config{
		ProxyEnabled:        false,
		NginxManaged:        false,
		HTTPListen:          ":80",
		HTTPSListen:         ":443",
		UpstreamHTTP:        "http://127.0.0.1:18080",
		UpstreamHTTPS:       "https://127.0.0.1:18443",
		UpstreamHTTPPort:    18080,
		UpstreamHTTPSPort:   18443,
		UpstreamTLSInsecure: false,
		UpstreamCAFile:      "",
		TrustedProxies:      []string{"127.0.0.0/8", "::1/128"},
		BodyLimitBytes:      1048576,
		CRSParanoiaLevel:    1,
		CRSDisabledRules:    []int{},
		WebBlockStatus:      403,
		CCEnabled:           true,
		CCMaxRequests:       120,
		CCWindowSec:         60,
		CCAction:            "429",
		CCBanSec:            600,
		CCPerURIEnabled:     false,
		CCPerURIMax:         30,
		BruteEnabled:        true,
		BrutePaths:          []string{"/wp-login.php", "/login", "/user/login", "/admin/login", "/wp-admin/admin-ajax.php", "/admin.php?s=login"},
		BruteMaxFail:        5,
		BruteWindowSec:      300,
		BruteBanSec:         1800,
		BruteStatusCodes:    []int{401},
		BruteBodyKeywords:   []string{"incorrect password", "is incorrect", "wrong password", "invalid password", "login_error", "密码错误", "用户名或密码错误", "密码不正确", "登录失败", "登陆失败"},
		ScannerBlock:        true,
		AutoBanEnabled:      true,
		AutoBanThreshold:    12,
		AutoBanWindowSec:    60,
		AutoBanSec:          3600,
		ChinaOnly:           false,
		BlockCountries:      []string{},
		BlockEmptyUA:        false,
		BlockCIDRs:          []string{},
		BlockURIs:           []string{},
		AllowURIs:           []string{},
		BlockUAs:            []string{},
		BlockMethods:        []string{},
		ServerLabel:         "中国香港",
		ServerLat:           22.2783,
		ServerLon:           114.1747,
		Whitelist:           []string{"127.0.0.0/8", "::1/128"},
		BanDefaultSec:       1800,
		Sites:               map[string]*SiteConfig{},
		VirtualPatches:      []VirtualPatch{},
		Advanced: AdvancedConfig{
			RolloutMonitorSec: 120, RolloutErrorRatePct: 15, RolloutCanaryPercent: 100,
			ParamProfileMinSamples: 100, ParamProfileWarmupSec: 3600,
			HoneypotBanSec: 3600, BotGuardMode: "challenge", BotGuardDifficulty: 4,
			BotGuardCCThreshold: 60, ClusterListen: "127.0.0.1:18888", ClusterSyncSec: 60,
			UpdatePrecheckMaxFP: 2,
		},
	}
}

func (c *Config) Normalize() error {
	if c.HTTPListen == "" {
		c.HTTPListen = ":80"
	}
	if c.HTTPSListen == "" {
		c.HTTPSListen = ":443"
	}
	if c.UpstreamHTTP == "" {
		c.UpstreamHTTP = "http://127.0.0.1:18080"
	}
	if c.UpstreamHTTPS == "" {
		c.UpstreamHTTPS = "https://127.0.0.1:18443"
	}
	if c.UpstreamHTTPPort <= 0 || c.UpstreamHTTPPort > 65535 {
		c.UpstreamHTTPPort = 18080
	}
	if c.UpstreamHTTPSPort <= 0 || c.UpstreamHTTPSPort > 65535 {
		c.UpstreamHTTPSPort = 18443
	}
	if c.BodyLimitBytes < 65536 {
		c.BodyLimitBytes = 65536
	}
	if c.BodyLimitBytes > 64*1024*1024 {
		c.BodyLimitBytes = 64 * 1024 * 1024
	}
	if c.CRSParanoiaLevel < 1 || c.CRSParanoiaLevel > 4 {
		c.CRSParanoiaLevel = 1
	}
	seenRuleID := map[int]bool{}
	cleanDisabled := make([]int, 0, len(c.CRSDisabledRules))
	for _, id := range c.CRSDisabledRules {
		if id <= 0 || id >= 1000000 || seenRuleID[id] {
			continue
		}
		seenRuleID[id] = true
		cleanDisabled = append(cleanDisabled, id)
	}
	sort.Ints(cleanDisabled)
	if len(cleanDisabled) > 200 {
		cleanDisabled = cleanDisabled[:200]
	}
	c.CRSDisabledRules = cleanDisabled
	c.UpstreamCAFile = strings.TrimSpace(c.UpstreamCAFile)
	if c.UpstreamCAFile != "" {
		if strings.ContainsAny(c.UpstreamCAFile, "\r\n\x00") {
			return fmt.Errorf("上游 CA 证书路径包含非法字符")
		}
		if st, err := os.Stat(c.UpstreamCAFile); err != nil || st.IsDir() {
			return fmt.Errorf("上游 CA 证书文件不存在或不可读: %s", c.UpstreamCAFile)
		}
	}
	if c.WebBlockStatus != 403 && c.WebBlockStatus != 406 && c.WebBlockStatus != 429 {
		c.WebBlockStatus = 403
	}
	if c.CCMaxRequests < 1 {
		c.CCMaxRequests = 120
	}
	if c.CCWindowSec < 1 {
		c.CCWindowSec = 60
	}
	if c.CCAction != "ban" {
		c.CCAction = "429"
	}
	if c.CCBanSec < 60 {
		c.CCBanSec = 600
	}
	if c.CCPerURIMax < 1 {
		c.CCPerURIMax = 30
	}
	if c.BruteMaxFail < 1 {
		c.BruteMaxFail = 5
	}
	if c.BruteWindowSec < 10 {
		c.BruteWindowSec = 300
	}
	if c.BruteBanSec < 60 {
		c.BruteBanSec = 1800
	}
	if c.BanDefaultSec < 60 {
		c.BanDefaultSec = 1800
	}
	if c.AutoBanThreshold < 2 {
		c.AutoBanThreshold = 12
	}
	if c.AutoBanWindowSec < 10 {
		c.AutoBanWindowSec = 60
	}
	if c.AutoBanSec < 60 {
		c.AutoBanSec = 3600
	}
	cleanCC := make([]string, 0, len(c.BlockCountries))
	seenCC := map[string]bool{}
	for _, cc := range c.BlockCountries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' && !seenCC[cc] {
			seenCC[cc] = true
			cleanCC = append(cleanCC, cc)
		}
	}
	c.BlockCountries = cleanCC
	var errNorm error
	c.BlockCIDRs, errNorm = normalizeStringList(c.BlockCIDRs, 500, 64)
	if errNorm != nil {
		return errNorm
	}
	for _, bc := range c.BlockCIDRs {
		if err := validateIPOrCIDR(bc); err != nil {
			return fmt.Errorf("黑名单网段条目无效 %q: %v", bc, err)
		}
	}
	c.BlockURIs, _ = normalizeStringList(c.BlockURIs, 500, 200)
	c.AllowURIs, _ = normalizeStringList(c.AllowURIs, 500, 200)
	c.BlockUAs, _ = normalizeStringList(c.BlockUAs, 500, 200)
	methods, _ := normalizeStringList(c.BlockMethods, 30, 16)
	cleanMethods := []string{}
	for _, m := range methods {
		m = strings.ToUpper(m)
		if isTokenMethod(m) {
			cleanMethods = append(cleanMethods, m)
		}
	}
	c.BlockMethods = cleanMethods
	if c.ServerLabel == "" {
		c.ServerLabel = "中国香港"
	}
	if c.ServerLat == 0 && c.ServerLon == 0 {
		c.ServerLat = 22.2783
		c.ServerLon = 114.1747
	}
	if c.Sites == nil {
		c.Sites = map[string]*SiteConfig{}
	}
	for k, s := range c.Sites {
		if s.Mode != "observe" && s.Mode != "block" && s.Mode != "off" {
			s.Mode = "block"
		}
		if s.Name == "" {
			s.Name = k
		}
		cleanDomains := make([]string, 0, len(s.Domains))
		for _, d := range s.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && !strings.Contains(d, "/") {
				cleanDomains = append(cleanDomains, d)
			}
		}
		s.Domains = cleanDomains
	}
	for i := range c.VirtualPatches {
		p := &c.VirtualPatches[i]
		if p.Severity == "" {
			p.Severity = "high"
		}
		if p.Action != "log" {
			p.Action = "block"
		}
	}
	if err := c.Advanced.Normalize(); err != nil {
		return err
	}
	cleanTrusted := make([]string, 0, len(c.TrustedProxies))
	for _, tp := range c.TrustedProxies {
		tp = strings.TrimSpace(tp)
		if tp == "" {
			continue
		}
		if err := validateIPOrCIDR(tp); err != nil {
			return fmt.Errorf("可信代理条目无效 %q: %v", tp, err)
		}
		cleanTrusted = append(cleanTrusted, tp)
	}
	if len(cleanTrusted) == 0 {
		cleanTrusted = []string{"127.0.0.0/8", "::1/128"}
	}
	c.TrustedProxies = cleanTrusted
	for _, w := range c.Whitelist {
		if err := validateIPOrCIDR(w); err != nil {
			return fmt.Errorf("白名单条目无效 %q: %v", w, err)
		}
	}
	return nil
}

func validateIPOrCIDR(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return fmt.Errorf("空地址")
	}
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("非法 IP")
	}
	return nil
}

func compilePrefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, nil
}

func ipAllowedByPrefixes(ipStr string, prefixes []netip.Prefix) bool {
	a, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func hostOnly(hostport string) string {
	hostport = strings.TrimSpace(strings.ToLower(hostport))
	if hostport == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.TrimSuffix(h, ".")
	}
	return strings.TrimSuffix(strings.Trim(hostport, "[]"), ".")
}

func matchDomain(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if pattern == "" || host == "" {
		return false
	}
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // 保留前导点，例如 .kuma2.cn
		// 仅匹配单层子域（RFC 6125）：标签层级数必须与通配符层级一致
		return strings.HasSuffix(host, suffix) && strings.Count(host, ".") == strings.Count(pattern, ".")
	}
	return false
}

func (c *Config) FindSite(hostport string) *SiteConfig {
	h := hostOnly(hostport)
	if h == "" || c.Sites == nil {
		return nil
	}
	if s, ok := c.Sites[h]; ok {
		return s
	}
	// 按域名长度降序匹配通配符（更具体的后缀优先），避免 Go map 随机遍历选中错误站点
	domains := make([]string, 0)
	for _, s := range c.Sites {
		if s == nil {
			continue
		}
		domains = append(domains, s.Domains...)
	}
	sort.Slice(domains, func(i, j int) bool {
		if len(domains[i]) != len(domains[j]) {
			return len(domains[i]) > len(domains[j])
		}
		return domains[i] < domains[j]
	})
	for _, d := range domains {
		if !matchDomain(d, h) {
			continue
		}
		for _, s := range c.Sites {
			if s == nil {
				continue
			}
			for _, sd := range s.Domains {
				if strings.EqualFold(strings.TrimSpace(sd), d) {
					return s
				}
			}
		}
	}
	return nil
}

func loadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, err
	}
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func saveJSONAtomic(path string, v interface{}, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readText(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func listConfFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasSuffix(n, ".conf") && !strings.HasSuffix(n, ".example") {
			out = append(out, filepath.Join(dir, n))
		}
	}
	sort.Strings(out)
	return out
}

func atoiDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func nowUnix() int64 { return time.Now().Unix() }
