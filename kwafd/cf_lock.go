package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

var builtinCFIPv4 = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

var builtinCFIPv6 = []string{
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

type CFIPManager struct {
	mu        sync.RWMutex
	prefixes  []netip.Prefix
	cidrs     []string
	updatedAt int64
	source    string
	cachePath string
}

func newCFIPManager(cachePath string) *CFIPManager {
	m := &CFIPManager{cachePath: cachePath}
	m.loadCache()
	return m
}

func (m *CFIPManager) loadCache() {
	if b, err := os.ReadFile(m.cachePath); err == nil {
		var data struct {
			CIDRs     []string `json:"cidrs"`
			UpdatedAt int64    `json:"updated_at"`
			Source    string   `json:"source"`
		}
		if json.Unmarshal(b, &data) == nil && len(data.CIDRs) > 0 {
			prefs, err := compilePrefixes(data.CIDRs)
			if err == nil && len(prefs) > 0 {
				m.prefixes, m.cidrs, m.updatedAt, m.source = prefs, data.CIDRs, data.UpdatedAt, data.Source
				return
			}
		}
	}
	m.resetBuiltin()
}

func (m *CFIPManager) resetBuiltin() {
	all := append(append([]string{}, builtinCFIPv4...), builtinCFIPv6...)
	prefs, _ := compilePrefixes(all)
	m.prefixes, m.cidrs = prefs, all
	if m.source == "" {
		m.source = "builtin"
	}
}

// Sync 从 Cloudflare 官方拉取最新回源 IP 段；拉取失败时保留原有网段绝不覆盖为空
func (m *CFIPManager) Sync() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}

	var cidrList []string
	for _, u := range []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("拉取 Cloudflare 官方 IP 段失败: %v（已保留原网段）", err)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("Cloudflare IP 接口返回 HTTP %d（已保留原网段）", resp.StatusCode)
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if _, err := netip.ParsePrefix(line); err == nil {
				cidrList = append(cidrList, line)
			}
		}
	}
	if len(cidrList) < 15 {
		return fmt.Errorf("Cloudflare 官方返回的有效 CIDR 数量异常（%d 个），拒绝覆盖原网段", len(cidrList))
	}
	prefs, err := compilePrefixes(cidrList)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.prefixes, m.cidrs = prefs, cidrList
	m.updatedAt = time.Now().Unix()
	m.source = "cloudflare_official"
	m.mu.Unlock()
	_ = saveJSONAtomic(m.cachePath, map[string]interface{}{
		"cidrs": cidrList, "updated_at": m.updatedAt, "source": m.source,
	}, 0600)
	return nil
}

// IsAllowedEdgeDirectIP 按 TCP 直连来源 IP 判定（不使用 XFF，防止伪造头绕过源站防漏）
func (m *CFIPManager) IsAllowedEdgeDirectIP(directIP string) bool {
	m.mu.RLock()
	prefs := m.prefixes
	m.mu.RUnlock()
	return ipAllowedByPrefixes(directIP, prefs)
}

func (m *CFIPManager) Status() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return map[string]interface{}{
		"cidr_count": len(m.cidrs), "updated_at": m.updatedAt, "source": m.source, "cidrs": m.cidrs,
	}
}

// SSLPrecheckReport 扫描所有站点证书有效性、SAN 域名覆盖与有效期，提前发现 526 隐患
func (a *App) sslPrecheck() map[string]interface{} {
	cfg := a.getConfig()
	type item struct {
		Name       string   `json:"name"`
		Domains    []string `json:"domains"`
		Cert       string   `json:"cert"`
		HasHTTPS   bool     `json:"has_https"`
		Mode       string   `json:"mode"`
		Status     string   `json:"status"` // ok / warning / error / none
		ExpireDays float64  `json:"expire_days"`
		NotAfter   string   `json:"not_after,omitempty"`
		Subject    string   `json:"subject,omitempty"`
		Issues     []string `json:"issues"`
	}
	var items []item
	okCnt, warnCnt, errCnt := 0, 0, 0
	now := time.Now()
	keys := make([]string, 0, len(cfg.Sites))
	for k := range cfg.Sites {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		s := cfg.Sites[k]
		if s == nil {
			continue
		}
		it := item{Name: s.Name, Domains: s.Domains, Cert: s.SSLCert, HasHTTPS: s.HasHTTPS || s.SSLCert != "", Mode: s.Mode, Status: "ok", Issues: []string{}}
		if s.SSLCert == "" || s.SSLKey == "" {
			it.Status = "none"
			it.Issues = append(it.Issues, "未配置 SSL 证书（仅适合纯 HTTP 站点；开启 Cloudflare Full Strict 前必须配置证书）")
			items = append(items, it)
			continue
		}
		pair, err := tls.LoadX509KeyPair(s.SSLCert, s.SSLKey)
		if err != nil {
			it.Status = "error"
			it.Issues = append(it.Issues, "证书与私钥无法配对加载: "+err.Error())
			errCnt++
			items = append(items, it)
			continue
		}
		var leaf *x509.Certificate
		if len(pair.Certificate) > 0 {
			c, perr := x509.ParseCertificate(pair.Certificate[0])
			if perr == nil {
				leaf = c
			}
		}
		if leaf == nil {
			it.Status = "error"
			it.Issues = append(it.Issues, "无法解析证书公钥内容")
			errCnt++
			items = append(items, it)
			continue
		}
		it.Subject = leaf.Subject.CommonName
		it.NotAfter = leaf.NotAfter.Format("2006-01-02 15:04:05")
		it.ExpireDays = leaf.NotAfter.Sub(now).Hours() / 24.0
		for _, d := range s.Domains {
			if d == "" || strings.HasPrefix(d, "*") {
				continue
			}
			if !certCoversHost(leaf, d) {
				it.Status = "error"
				it.Issues = append(it.Issues, "证书 SAN/CN 未覆盖域名 "+d+"（Cloudflare Full Strict 将报 526）")
			}
		}
		// 多级子域检查：站点域名本身若为 3 级子域但证书仅为 2 级通配符（上面 certCoversHost 已检查）
		if leaf.NotAfter.Before(now) {
			it.Status = "error"
			it.Issues = append(it.Issues, "证书已过期，Cloudflare Full Strict 必报 526")
		} else if it.ExpireDays < 14 {
			if it.Status == "ok" {
				it.Status = "warning"
			}
			it.Issues = append(it.Issues, fmt.Sprintf("证书将在 %.1f 天后到期，请及时续签", it.ExpireDays))
		}
		switch it.Status {
		case "ok":
			okCnt++
		case "warning":
			warnCnt++
		case "error":
			errCnt++
		}
		items = append(items, it)
	}
	return map[string]interface{}{
		"ok": okCnt, "warning": warnCnt, "error": errCnt, "total": len(items), "sites": items,
	}
}
