package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// sslCertCandidate 保存一份已验证密钥匹配且有效期充足的证书。
type sslCertCandidate struct {
	certPath string
	keyPath  string
	leaf     *x509.Certificate
}

const keepSSLBeginMarker = "# KWAF-KEEP-SSL-BEGIN"

// collectRestoreCertPool 在交还 80/443 给 Nginx 前收集可用证书来源：
// 1. 当前 vhost 目录各 conf 中的 ssl_certificate / ssl_certificate_key；
// 2. 当前 KWAF 配置中各站点记录的证书路径；
// 3. 宝塔证书目录（VhostDir 同级 cert/*/{fullchain.pem,privkey.pem}）。
// 仅保留密钥配对成功、已生效且距过期超过 24 小时的证书。
func collectRestoreCertPool() []sslCertCandidate {
	type pair struct{ cert, key string }
	pairs := []pair{}
	seen := map[string]bool{}
	addPair := func(certPath, keyPath string) {
		certPath = stripQuotes(strings.TrimSpace(certPath))
		keyPath = stripQuotes(strings.TrimSpace(keyPath))
		if certPath == "" || keyPath == "" || strings.Contains(certPath, "$") || strings.Contains(keyPath, "$") {
			return
		}
		k := certPath + "|" + keyPath
		if !seen[k] {
			seen[k] = true
			pairs = append(pairs, pair{certPath, keyPath})
		}
	}

	if files, err := filepath.Glob(filepath.Join(VhostDir, "*.conf")); err == nil {
		for _, f := range files {
			if b, err := os.ReadFile(f); err == nil {
				_, c, k := parseVhostMeta(string(b))
				addPair(c, k)
			}
		}
	}
	if b, err := os.ReadFile(DefaultConfigPath); err == nil {
		var cfg Config
		if json.Unmarshal(b, &cfg) == nil {
			for _, s := range cfg.Sites {
				if s != nil {
					addPair(s.SSLCert, s.SSLKey)
				}
			}
		}
	}
	// 宝塔证书目录兜底：HTTP-only 站点本身没写证书，但服务器上已有其他站点的泛域名证书
	vhostCertDir := filepath.Join(filepath.Dir(filepath.Clean(VhostDir)), "cert")
	if certFiles, err := filepath.Glob(filepath.Join(vhostCertDir, "*", "fullchain.pem")); err == nil {
		for _, cf := range certFiles {
			kf := filepath.Join(filepath.Dir(cf), "privkey.pem")
			if st, err := os.Stat(kf); err == nil && !st.IsDir() {
				addPair(cf, kf)
			}
		}
	}

	pool := make([]sslCertCandidate, 0, len(pairs))
	now := time.Now()
	for _, p := range pairs {
		pairCert, err := tls.LoadX509KeyPair(p.cert, p.key)
		if err != nil || len(pairCert.Certificate) == 0 {
			continue
		}
		leaf, err := x509.ParseCertificate(pairCert.Certificate[0])
		if err != nil {
			continue
		}
		if now.Before(leaf.NotBefore) || now.Add(24*time.Hour).After(leaf.NotAfter) {
			continue
		}
		pool = append(pool, sslCertCandidate{certPath: p.cert, keyPath: p.key, leaf: leaf})
	}
	return pool
}

// certMatchesServerName 判断证书是否覆盖 server_name（支持精确域名、IP 与 *. 通配符）。
func certMatchesServerName(leaf *x509.Certificate, name string) bool {
	name = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))
	if name == "" || strings.Contains(name, "*") && !strings.HasPrefix(name, "*.") {
		return false
	}
	if strings.HasPrefix(name, "*.") {
		return certCoversHost(leaf, "kwaf-cert-check."+name[2:])
	}
	return certCoversHost(leaf, name)
}

// pickRestoreCertForDomains 为恢复后的站点选择最合适的证书：
// 优先覆盖最多未被其他 SSL 站点占用的域名；同分优先域名列表更短（更专用）的证书，再按路径字典序保证确定性。
func pickRestoreCertForDomains(pool []sslCertCandidate, domains []string, occupied443 map[string]bool) *sslCertCandidate {
	candidatesDomains := []string{}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || occupied443[d] {
			continue
		}
		candidatesDomains = append(candidatesDomains, d)
	}
	if len(candidatesDomains) == 0 {
		return nil
	}
	bestIdx := -1
	bestScore := 0
	bestSANCount := 1 << 30
	for i := range pool {
		c := pool[i]
		score := 0
		for _, d := range candidatesDomains {
			if certMatchesServerName(c.leaf, d) {
				score++
			}
		}
		if score == 0 {
			continue
		}
		sanCount := len(c.leaf.DNSNames)
		better := false
		if bestIdx < 0 || score > bestScore {
			better = true
		} else if score == bestScore {
			if sanCount < bestSANCount {
				better = true
			} else if sanCount == bestSANCount && c.certPath < pool[bestIdx].certPath {
				better = true
			}
		}
		if better {
			bestIdx = i
			bestScore = score
			bestSANCount = sanCount
		}
	}
	if bestIdx < 0 {
		return nil
	}
	return &pool[bestIdx]
}

// supplementHTTPOnlyVhostSSL 给仅监听 HTTP 的恢复配置注入 443 SSL 监听与有效证书。
// 直接写入主 server 块内部：下次 KWAF 接管时 rewriteVhostContent 会把 listen 443 ssl
// 平滑改写为本地回源端口 127.0.0.1:18443 ssl，与既有生命周期完全兼容。
func supplementHTTPOnlyVhostSSL(content string, cand *sslCertCandidate) (string, bool) {
	if cand == nil || cand.leaf == nil || hasSSLServerBlock(content) || strings.Contains(content, keepSSLBeginMarker) {
		return content, false
	}
	lines := strings.Split(content, "\n")
	depth := 0
	serverDepth := 0
	pendingServer := false
	insertAfter := -1
	indent := "    "

	for i, raw := range lines {
		code := raw
		if idx := strings.Index(code, "#"); idx >= 0 {
			code = code[:idx]
		}
		openB := strings.Count(code, "{")
		closeB := strings.Count(code, "}")

		if serverDepth == 0 {
			if !pendingServer && reServerStart.MatchString(code) {
				pendingServer = true
			}
			if pendingServer && openB > 0 {
				serverDepth = depth + 1
				pendingServer = false
			}
		}

		if serverDepth > 0 && depth == serverDepth {
			if m := reListenLine.FindStringSubmatch(raw); m != nil {
				if port, isSSL, ok := parseListenPort(m[1]); ok && port == 80 && !isSSL {
					insertAfter = i
					indent = raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
					break
				}
			}
		}

		depth += openB - closeB
		if depth < 0 {
			depth = 0
		}
		if serverDepth > 0 && depth < serverDepth {
			serverDepth = 0
			pendingServer = false
		}
	}
	if insertAfter < 0 {
		return content, false
	}

	quotePath := func(p string) string {
		if strings.ContainsAny(p, " \t") {
			return `"` + p + `"`
		}
		return p
	}
	block := []string{
		indent + keepSSLBeginMarker + " 卸载/直连交还后保留有效 HTTPS 证书，避免 443 回落默认错误证书触发 Cloudflare 526；重新接管时由 KWAF 自动改写为本地回源端口",
		indent + "listen 443 ssl;",
		indent + "ssl_certificate " + quotePath(cand.certPath) + ";",
		indent + "ssl_certificate_key " + quotePath(cand.keyPath) + ";",
		indent + "# KWAF-KEEP-SSL-END",
	}
	out := make([]string, 0, len(lines)+len(block))
	out = append(out, lines[:insertAfter+1]...)
	out = append(out, block...)
	out = append(out, lines[insertAfter+1:]...)
	return strings.Join(out, "\n"), true
}

// collectOccupiedHTTPSDomains 收集交还后已确定拥有 443 SSL 监听的其他站点域名，
// 避免给 HTTP-only 站点补 443 时与其产生 server_name 冲突。
func collectOccupiedHTTPSDomains(manifest map[string]string) map[string]bool {
	occupied := map[string]bool{}
	mark := func(content string) {
		if !hasSSLServerBlock(content) {
			return
		}
		doms, _, _ := parseVhostMeta(content)
		for _, d := range doms {
			occupied[d] = true
		}
	}
	for _, bak := range manifest {
		if b, err := os.ReadFile(bak); err == nil {
			mark(string(b))
		}
	}
	if files, err := filepath.Glob(filepath.Join(VhostDir, "*.conf")); err == nil {
		for _, f := range files {
			if _, managed := manifest[f]; managed {
				continue
			}
			if b, err := os.ReadFile(f); err == nil {
				mark(string(b))
			}
		}
	}
	return occupied
}
