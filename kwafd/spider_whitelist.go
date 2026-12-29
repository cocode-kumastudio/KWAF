package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// 搜索引擎蜘蛛白名单（防 UA 伪造）：
// 仅对 UA 声称自己是已知搜索引擎蜘蛛的请求触发核验（普通访客零额外开销），
// 先反查 PTR，确认 PTR 域名属于该蜘蛛官方后缀，再做正向 A 解析确认解析结果包含原 IP（双向一致才认）。
// 验证通过后跳过 PoW 反爬挑战与蜜饵封禁，避免误伤 SEO 收录。

var (
	spiderLookupAddr = func(ctx context.Context, ip string) ([]string, error) { return net.DefaultResolver.LookupAddr(ctx, ip) }
	spiderLookupIP   = func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
)

type spiderFamily struct {
	Key      string
	UATokens []string
	Domains  []string
}

var spiderFamilies = []spiderFamily{
	{Key: "baidu", UATokens: []string{"baiduspider"}, Domains: []string{"baidu.com", "baidu.jp"}},
	{Key: "google", UATokens: []string{"googlebot", "google-inspectiontool", "googleother"}, Domains: []string{"googlebot.com", "google.com"}},
	{Key: "bing", UATokens: []string{"bingbot", "msnbot", "bingpreview"}, Domains: []string{"search.msn.com"}},
	{Key: "sogou", UATokens: []string{"sogou"}, Domains: []string{"sogou.com"}},
	{Key: "360", UATokens: []string{"360spider", "haosouspider"}, Domains: []string{"360.cn", "haosou.com"}},
	{Key: "bytedance", UATokens: []string{"bytespider"}, Domains: []string{"bytedance.com"}},
}

type spiderCacheEntry struct {
	Verified  bool
	Engine    string
	PTR       string
	ExpiresAt time.Time
}

var spiderInitMu sync.Mutex

type spiderCache struct {
	mu sync.Mutex
	m  map[string]spiderCacheEntry
}

func newSpiderCache() *spiderCache { return &spiderCache{m: map[string]spiderCacheEntry{}} }

func (c *spiderCache) get(ip string) (spiderCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[ip]
	if !ok || time.Now().After(e.ExpiresAt) {
		if ok {
			delete(c.m, ip)
		}
		return spiderCacheEntry{}, false
	}
	return e, true
}

func (c *spiderCache) put(ip string, e spiderCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) > 20000 {
		now := time.Now()
		for k, v := range c.m {
			if now.After(v.ExpiresAt) {
				delete(c.m, k)
			}
		}
		if len(c.m) > 30000 {
			c.m = map[string]spiderCacheEntry{}
		}
	}
	c.m[ip] = e
}

func (c *spiderCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m = map[string]spiderCacheEntry{}
}

// matchSpiderFamilyByUA 返回该 UA 对应的搜索引擎族（不匹配任何蜘蛛 UA 返回 nil，零开销直接跳过）
func matchSpiderFamilyByUA(ua string) *spiderFamily {
	low := strings.ToLower(ua)
	for i := range spiderFamilies {
		for _, tok := range spiderFamilies[i].UATokens {
			if strings.Contains(low, tok) {
				return &spiderFamilies[i]
			}
		}
	}
	return nil
}

func domainInSuffixes(host string, suffixes []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, suf := range suffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

// verifySearchSpiderForFamily 执行 PTR 反查 + 后缀校验 + 正向 A 解析一致性确认
func verifySearchSpiderForFamily(ip string, fam *spiderFamily) (bool, string) {
	if net.ParseIP(ip) == nil {
		return false, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ptrs, err := spiderLookupAddr(ctx, ip)
	if err != nil || len(ptrs) == 0 {
		return false, ""
	}
	for _, ptr := range ptrs {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ptr), "."))
		if !domainInSuffixes(clean, fam.Domains) {
			continue
		}
		// 正向解析确认：防止攻击者伪造 rDNS 指向自己控制的 PTR 域名
		ips, lerr := spiderLookupIP(ctx, clean)
		if lerr != nil {
			continue
		}
		for _, forwardIP := range ips {
			if forwardIP.String() == net.ParseIP(ip).String() {
				return true, clean
			}
		}
	}
	return false, ""
}

// isVerifiedSearchSpider 判断来源 IP 是否为经过双向 DNS 核验的搜索引擎蜘蛛（带缓存：正结果 24h，负结果 5 分钟）
func (a *App) isVerifiedSearchSpider(ip, ua string) (bool, string) {
	fam := matchSpiderFamilyByUA(ua)
	if fam == nil {
		return false, ""
	}
	adv := a.getAdv()
	if adv.spiders == nil {
		spiderInitMu.Lock()
		if adv.spiders == nil {
			adv.spiders = newSpiderCache()
		}
		spiderInitMu.Unlock()
	}
	if ent, ok := adv.spiders.get(ip); ok {
		// UA 引擎族与缓存验证引擎必须一致（防止先拿真百度 IP 再用 Googlebot UA 访问时混淆）
		if ent.Verified && ent.Engine != fam.Key {
			return false, ""
		}
		if ent.Verified {
			return true, fam.Key
		}
		return false, ""
	}
	ok, ptr := verifySearchSpiderForFamily(ip, fam)
	ent := spiderCacheEntry{
		Verified: ok, Engine: fam.Key, PTR: ptr,
	}
	if ok {
		ent.ExpiresAt = time.Now().Add(24 * time.Hour)
	} else {
		ent.ExpiresAt = time.Now().Add(5 * time.Minute)
	}
	adv.spiders.put(ip, ent)
	return ok, ptr
}

// shouldBypassSpiderProtection 判断当前请求是否应跳过 PoW 挑战与蜜饵拦截（受配置开关控制）
func (a *App) shouldBypassSpiderProtection(ip, ua string) (bool, string) {
	if a.getConfig().Advanced.SpiderWhitelistDisabled {
		return false, ""
	}
	return a.isVerifiedSearchSpider(ip, ua)
}

// adminVerifySpider 供面板手动输入 IP 测试反查结果（不带缓存，使用全量官方后缀核验）
func adminVerifySpider(ip string) map[string]interface{} {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return map[string]interface{}{"ok": false, "error": "请输入合法的 IPv4 或 IPv6 地址"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ptrs, err := spiderLookupAddr(ctx, ip)
	if err != nil {
		return map[string]interface{}{"ok": true, "verified": false, "ip": ip, "ptr": []string{}, "detail": "PTR 反查失败或无记录：" + err.Error()}
	}
	allDomains := []string{}
	for _, fam := range spiderFamilies {
		allDomains = append(allDomains, fam.Domains...)
	}
	for _, ptr := range ptrs {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ptr), "."))
		if !domainInSuffixes(clean, allDomains) {
			continue
		}
		ips, lerr := spiderLookupIP(ctx, clean)
		if lerr != nil {
			continue
		}
		for _, forwardIP := range ips {
			if forwardIP.String() == parsed.String() {
				engine := "search_spider"
				for _, fam := range spiderFamilies {
					if domainInSuffixes(clean, fam.Domains) {
						engine = fam.Key
						break
					}
				}
				return map[string]interface{}{
					"ok": true, "verified": true, "ip": ip, "ptr": clean, "engine": engine,
					"detail": "双向 DNS 核验一致：该 IP 属于 " + engine + " 官方蜘蛛网域",
				}
			}
		}
	}
	return map[string]interface{}{
		"ok": true, "verified": false, "ip": ip, "ptr": ptrs,
		"detail": "反查域名未命中搜索引擎官方后缀或正向解析不一致（无法确认为真实蜘蛛）",
	}
}
