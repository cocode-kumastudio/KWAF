package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type NginxManager struct {
	mu         sync.Mutex
	lastRun    int64
	lastOK     bool
	lastErr    string
	lastDetail string
}

func NewNginxManager() *NginxManager {
	return &NginxManager{}
}

func (nm *NginxManager) Status() map[string]interface{} {
	nm.mu.Lock()
	defer nm.mu.Unlock()
	return map[string]interface{}{
		"last_run":     nm.lastRun,
		"last_ok":      nm.lastOK,
		"last_error":   nm.lastErr,
		"last_detail":  nm.lastDetail,
		"nginx_binary": findNginxBinary(),
		"protected":    nm.ManagedSiteCount(),
	}
}

func (nm *NginxManager) ManagedSiteCount() int {
	m := nm.loadManifest()
	return len(m)
}

func findNginxBinary() string {
	// 支持测试与隔离环境通过 KWAF_NGINX_BIN 覆盖；设为 none/- 时禁用外部 nginx 调用
	if v := strings.TrimSpace(os.Getenv("KWAF_NGINX_BIN")); v != "" {
		if v == "-" || strings.EqualFold(v, "none") {
			return ""
		}
		return v
	}
	candidates := []string{"/www/server/nginx/sbin/nginx", "/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx"}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("nginx"); err == nil {
		return p
	}
	return ""
}

var (
	reListenLine  = regexp.MustCompile(`^\s*listen\s+([^;]+);\s*(#.*)?$`)
	reServerStart = regexp.MustCompile(`^\s*server(\s|\{|$)`)
	reServerName  = regexp.MustCompile(`(?mi)^\s*server_name\s+([^;]+);`)
	reSSLCert     = regexp.MustCompile(`(?mi)^\s*ssl_certificate\s+([^;]+);`)
	reSSLKey      = regexp.MustCompile(`(?mi)^\s*ssl_certificate_key\s+([^;]+);`)
	// BT 强制 HTTPS 规则检测 $server_port != 443；vhost 改听 18443 后需改用 $scheme 判断，
	// 否则 SSL 回源端口会被误判为 HTTP 并 301 跳转到自身（死循环）。
	reServerPortNE443 = regexp.MustCompile(`\(\s*\$server_port\s*!=\s*443\s*\)`)
	reHostWithPort    = regexp.MustCompile(`^(\s*proxy_set_header\s+(?:Host|X-Host)\s+)\$host:\$server_port(\s*;.*)$`)
)

func stripQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func parseListenPort(argList string) (port int, isSSL bool, ok bool) {
	fields := strings.Fields(argList)
	if len(fields) == 0 {
		return 0, false, false
	}
	for _, f := range fields[1:] {
		if strings.ToLower(strings.Trim(f, "'\"")) == "ssl" {
			isSSL = true
		}
	}
	first := strings.Trim(fields[0], `'"`)
	idx := strings.LastIndex(first, ":")
	portStr := first
	if idx >= 0 {
		portStr = first[idx+1:]
	}
	p := atoiDefault(portStr, -1)
	if p < 0 {
		return 0, isSSL, false
	}
	return p, isSSL, true
}

func rewriteVhostContent(content string, httpPort, httpsPort int) (string, bool) {
	lines := strings.Split(content, "\n")
	depth := 0
	serverDepth := 0
	pendingServer := false
	seenRepl := map[string]bool{}
	changed := false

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
				seenRepl = map[string]bool{}
			}
			if pendingServer && openB > 0 {
				serverDepth = depth + 1
				pendingServer = false
			}
		}

		if serverDepth > 0 {
			trimmedCode := strings.TrimSpace(code)
			if !strings.HasPrefix(trimmedCode, "#") {
				if m := reHostWithPort.FindStringSubmatch(raw); m != nil {
					lines[i] = m[1] + "$host" + m[2]
					changed = true
					raw = lines[i]
				}
				if depth == serverDepth && reServerPortNE443.MatchString(trimmedCode) {
					lines[i] = reServerPortNE443.ReplaceAllString(raw, "($$scheme != https)")
					changed = true
					raw = lines[i]
					code = raw
					if idx := strings.Index(code, "#"); idx >= 0 {
						code = code[:idx]
					}
					openB = strings.Count(code, "{")
					closeB = strings.Count(code, "}")
				}
			}
		}

		if serverDepth > 0 && depth == serverDepth {
			if m := reListenLine.FindStringSubmatch(raw); m != nil {
				port, isSSL, ok := parseListenPort(m[1])
				if ok {
					var repl string
					if port == 80 && !isSSL {
						repl = fmt.Sprintf("listen 127.0.0.1:%d;", httpPort)
					} else if port == 443 || (port == 80 && isSSL) {
						repl = fmt.Sprintf("listen 127.0.0.1:%d ssl;", httpsPort)
					}
					if repl != "" {
						indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
						if strings.TrimSpace(raw) != repl || seenRepl[repl] {
							if seenRepl[repl] {
								lines[i] = indent + "# KWAF merged duplicate listen"
							} else {
								lines[i] = indent + repl
							}
							changed = true
						}
						seenRepl[repl] = true
					}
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
			seenRepl = map[string]bool{}
		}
	}
	return strings.Join(lines, "\n"), changed
}

func parseVhostMeta(content string) (domains []string, sslCert, sslKey string) {
	seen := map[string]bool{}
	for _, m := range reServerName.FindAllStringSubmatch(content, -1) {
		for _, f := range strings.Fields(m[1]) {
			d := strings.ToLower(strings.Trim(stripQuotes(f), `'"`))
			if d == "" || d == "_" || strings.Contains(d, "$") {
				continue
			}
			if regexp.MustCompile(`^[a-z0-9.*-]+$`).MatchString(d) && !seen[d] {
				seen[d] = true
				domains = append(domains, d)
			}
		}
	}
	if m := reSSLCert.FindStringSubmatch(content); len(m) > 1 {
		sslCert = stripQuotes(strings.Fields(m[1])[0])
	}
	if m := reSSLKey.FindStringSubmatch(content); len(m) > 1 {
		sslKey = stripQuotes(strings.Fields(m[1])[0])
	}
	return
}

func (nm *NginxManager) manifestPath() string {
	return filepath.Join(BackupDir, "manifest.json")
}

func (nm *NginxManager) loadManifest() map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(nm.manifestPath())
	if err != nil {
		return m
	}
	_ = json.Unmarshal(b, &m)
	return m
}

func (nm *NginxManager) saveManifest(m map[string]string) error {
	return saveJSONAtomic(nm.manifestPath(), m, 0600)
}

func (nm *NginxManager) ensureBackup(origPath string, manifest map[string]string) (string, error) {
	if bp, ok := manifest[origPath]; ok {
		if _, err := os.Stat(bp); err == nil {
			return bp, nil
		}
	}
	b, err := os.ReadFile(origPath)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(origPath)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(origPath))
	bp := filepath.Join(BackupDir, fmt.Sprintf("orig_%s.conf", hex.EncodeToString(h[:])[:12]))
	if err := os.WriteFile(bp, b, st.Mode().Perm()); err != nil {
		return "", err
	}
	manifest[origPath] = bp
	if err := nm.saveManifest(manifest); err != nil {
		return "", err
	}
	return bp, nil
}

func atomicWritePreservingMode(path string, data []byte) error {
	mode := os.FileMode(0644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp := path + fmt.Sprintf(".kwaf_tmp_%d", time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func runNginxCmd(timeoutSec int, nginxBin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nginxBin, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (nm *NginxManager) testConfig(nginxBin string) error {
	out, err := runNginxCmd(25, nginxBin, "-t")
	if err != nil {
		if len(out) > 1500 {
			out = out[len(out)-1500:]
		}
		return fmt.Errorf("nginx -t 失败: %v\n%s", err, out)
	}
	return nil
}

func (nm *NginxManager) reloadNginx(nginxBin string) error {
	out, err := runNginxCmd(30, nginxBin, "-s", "reload")
	if err == nil {
		return nil
	}
	out2, err2 := runNginxCmd(30, "/bin/systemctl", "reload", "nginx")
	if err2 == nil {
		return nil
	}
	return fmt.Errorf("nginx reload 失败: %v %s / systemctl: %v %s", err, out, err2, out2)
}

func (nm *NginxManager) realipContent() string {
	return "# KWAF real client IP passthrough\nset_real_ip_from 127.0.0.1;\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;\n"
}

func (nm *NginxManager) shouldWriteRealIP() string {
	ngConf := "/www/server/nginx/conf/nginx.conf"
	txt := readText(ngConf)
	if strings.Contains(txt, "vhost/nginx/*.conf") {
		return filepath.Join(VhostDir, "00-kwaf-realip.conf")
	}
	return ""
}

func (nm *NginxManager) Reconcile(cfg *Config) (map[string]interface{}, error) {
	nm.mu.Lock()
	defer nm.mu.Unlock()
	nm.lastRun = time.Now().Unix()

	if !cfg.ProxyEnabled || !cfg.NginxManaged {
		return map[string]interface{}{"ok": true, "changed": false, "skipped": true}, nil
	}
	if reasons := globalConflictManager.blockingTakeoverReasons(); len(reasons) > 0 {
		nm.mu.Unlock()
		nm.lastOK = false
		nm.lastErr = strings.Join(reasons, "；")
		nm.mu.Lock()
		return nil, errors.New(nm.lastErr)
	}
	nginxBin := findNginxBinary()
	if nginxBin == "" {
		nm.lastOK = false
		nm.lastErr = "未检测到 Nginx 二进制，请先在宝塔安装 Nginx"
		return nil, errors.New(nm.lastErr)
	}
	if _, err := os.Stat(VhostDir); err != nil {
		nm.lastOK = false
		nm.lastErr = "未找到宝塔 Nginx vhost 目录（" + VhostDir + "），请先安装 Nginx 并创建站点"
		return nil, errors.New(nm.lastErr)
	}

	manifest := nm.loadManifest()
	candidates := []string{}
	files, _ := filepath.Glob(filepath.Join(VhostDir, "*.conf"))
	sort.Strings(files)
	for _, f := range files {
		b := filepath.Base(f)
		if strings.HasPrefix(b, "00-kwaf") || strings.HasPrefix(b, "kwaf_") {
			continue
		}
		candidates = append(candidates, f)
	}
	ngMain := "/www/server/nginx/conf/nginx.conf"
	if _, err := os.Stat(ngMain); err == nil {
		candidates = append(candidates, ngMain)
	}

	preImages := map[string][]byte{}
	createdNew := []string{}
	manifestAdded := []string{}
	modified := []string{}

	rollback := func() {
		for p, b := range preImages {
			_ = atomicWritePreservingMode(p, b)
		}
		for _, p := range createdNew {
			_ = os.Remove(p)
		}
		for _, p := range manifestAdded {
			delete(manifest, p)
		}
		_ = nm.saveManifest(manifest)
	}

	for _, path := range candidates {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		newTxt, changed := rewriteVhostContent(string(b), cfg.UpstreamHTTPPort, cfg.UpstreamHTTPSPort)
		if !changed {
			continue
		}
		if strings.Count(newTxt, "{") != strings.Count(newTxt, "}") {
			continue
		}
		preImages[path] = b
		if _, exists := manifest[path]; !exists {
			manifestAdded = append(manifestAdded, path)
		}
		if _, err := nm.ensureBackup(path, manifest); err != nil {
			rollback()
			nm.lastOK = false
			nm.lastErr = "备份失败: " + err.Error()
			return nil, errors.New(nm.lastErr)
		}
		if err := atomicWritePreservingMode(path, []byte(newTxt)); err != nil {
			rollback()
			nm.lastOK = false
			nm.lastErr = "写入站点配置失败: " + err.Error()
			return nil, errors.New(nm.lastErr)
		}
		modified = append(modified, path)
	}

	if rp := nm.shouldWriteRealIP(); rp != "" {
		desired := nm.realipContent()
		if old, err := os.ReadFile(rp); err != nil || string(old) != desired {
			if _, existed := manifest[rp]; existed {
				preImages[rp] = old
			} else {
				preImages[rp] = nil
				createdNew = append(createdNew, rp)
			}
			if err := os.WriteFile(rp, []byte(desired), 0644); err != nil {
				rollback()
			} else {
				modified = append(modified, rp)
			}
		}
	}

	if len(modified) == 0 {
		nm.lastOK = true
		nm.lastErr = ""
		nm.lastDetail = "所有站点端口已在 KWAF 内部监听，无需调整"
		return map[string]interface{}{"ok": true, "changed": false, "modified": modified, "message": nm.lastDetail}, nil
	}

	if err := nm.testConfig(nginxBin); err != nil {
		rollback()
		rollErr := nm.testConfig(nginxBin)
		nm.lastOK = false
		nm.lastErr = err.Error() + "（已自动回滚本次改动）"
		nm.lastDetail = fmt.Sprintf("回滚后 nginx -t 状态: %v", rollErr == nil)
		return nil, errors.New(nm.lastErr)
	}

	if err := nm.reloadNginx(nginxBin); err != nil {
		nm.lastOK = false
		nm.lastErr = err.Error()
		nm.lastDetail = fmt.Sprintf("已修改 %d 个文件，nginx -t 通过但平滑重载失败", len(modified))
		return nil, errors.New(nm.lastErr)
	}

	nm.lastOK = true
	nm.lastErr = ""
	nm.lastDetail = fmt.Sprintf("已平滑接管端口，本次更新 %d 个配置文件", len(modified))
	return map[string]interface{}{
		"ok":       true,
		"changed":  true,
		"modified": modified,
		"message":  nm.lastDetail,
	}, nil
}

func (nm *NginxManager) RestoreAll() (map[string]interface{}, error) {
	nm.mu.Lock()
	defer nm.mu.Unlock()

	nginxBin := findNginxBinary()
	manifest := nm.loadManifest()
	preImages := map[string][]byte{}
	restored := []string{}
	httpsPreserved := []string{}
	var errs []string

	// 交还 80/443 后，原本仅监听 80 的站点此前是由 kwafd 用其他有效证书（如泛域名证书）承接 HTTPS；
	// 直接还原纯 80 配置会让 443 落到默认 server 的过期/错误证书上，引发 Cloudflare 526。
	// 因此在有可用且覆盖域名证书的前提下，为这类站点保留 443 SSL 监听。
	certPool := collectRestoreCertPool()
	occupied443 := collectOccupiedHTTPSDomains(manifest)
	origPaths := make([]string, 0, len(manifest))
	for orig := range manifest {
		origPaths = append(origPaths, orig)
	}
	sort.Strings(origPaths)

	for _, orig := range origPaths {
		bak := manifest[orig]
		b, err := os.ReadFile(bak)
		if err != nil {
			errs = append(errs, fmt.Sprintf("读取备份失败 %s: %v", orig, err))
			continue
		}
		writeData := b
		cleanOrig := filepath.Clean(orig)
		baseName := filepath.Base(cleanOrig)
		if filepath.Dir(cleanOrig) == filepath.Clean(VhostDir) &&
			strings.HasSuffix(strings.ToLower(baseName), ".conf") &&
			!strings.HasPrefix(baseName, "00-") && !strings.HasPrefix(baseName, "kwaf_") {
			origContent := string(b)
			if !hasSSLServerBlock(origContent) {
				vhDomains, _, _ := parseVhostMeta(origContent)
				if cand := pickRestoreCertForDomains(certPool, vhDomains, occupied443); cand != nil {
					if newContent, ok := supplementHTTPOnlyVhostSSL(origContent, cand); ok {
						writeData = []byte(newContent)
						httpsPreserved = append(httpsPreserved, baseName)
						for _, d := range vhDomains {
							occupied443[strings.ToLower(strings.TrimSpace(d))] = true
						}
					}
				}
			}
		}
		cur, _ := os.ReadFile(orig)
		preImages[orig] = cur
		if err := atomicWritePreservingMode(orig, writeData); err != nil {
			errs = append(errs, fmt.Sprintf("恢复失败 %s: %v", orig, err))
			continue
		}
		restored = append(restored, orig)
	}
	rp := filepath.Join(VhostDir, "00-kwaf-realip.conf")
	if _, err := os.Stat(rp); err == nil {
		os.Remove(rp)
	}

	if nginxBin != "" {
		if err := nm.testConfig(nginxBin); err != nil {
			for p, b := range preImages {
				_ = atomicWritePreservingMode(p, b)
			}
			errs = append(errs, "恢复后配置校验未通过，已回退恢复操作: "+err.Error())
			nm.lastOK = false
			nm.lastErr = strings.Join(errs, "; ")
			return map[string]interface{}{"ok": false, "restored": restored, "errors": errs}, errors.New(nm.lastErr)
		}
		if len(restored) > 0 {
			if err := nm.reloadNginx(nginxBin); err != nil {
				errs = append(errs, "配置已恢复但 Nginx 重载失败: "+err.Error())
			}
		}
	}

	_ = nm.saveManifest(map[string]string{})
	nm.lastOK = len(errs) == 0
	nm.lastErr = strings.Join(errs, "; ")
	nm.lastDetail = fmt.Sprintf("已恢复 %d 个原始配置，80/443 交还 Nginx", len(restored))
	if len(httpsPreserved) > 0 {
		nm.lastDetail += fmt.Sprintf("；其中 %d 个纯 HTTP 站点已保留有效 SSL 证书监听 443（防止卸载/直连后出现证书错误或 526）", len(httpsPreserved))
	}
	return map[string]interface{}{
		"ok":              len(errs) == 0,
		"restored":        restored,
		"https_preserved": httpsPreserved,
		"errors":          errs,
		"message":         nm.lastDetail,
	}, nil
}

func SyncSiteFromVhost(siteName string) (*SiteConfig, error) {
	if !regexp.MustCompile(`^[a-zA-Z0-9._*-]+$`).MatchString(siteName) || strings.Contains(siteName, "..") {
		return nil, errors.New("站点名称包含非法字符")
	}
	confPath := filepath.Join(VhostDir, siteName+".conf")
	cleanBase := filepath.Clean(confPath)
	if !strings.HasPrefix(cleanBase, filepath.Clean(VhostDir)+string(os.PathSeparator)) {
		return nil, errors.New("非法站点配置路径")
	}
	b, err := os.ReadFile(cleanBase)
	if err != nil {
		return nil, fmt.Errorf("未找到宝塔 Nginx 站点配置 %s（请确认站点已创建且使用 Nginx）", confPath)
	}
	domains, cert, key := parseVhostMeta(string(b))
	if len(domains) == 0 {
		return nil, errors.New("站点配置中未找到有效的 server_name 域名")
	}
	return &SiteConfig{
		Name:      siteName,
		Domains:   domains,
		VhostFile: cleanBase,
		SSLCert:   cert,
		SSLKey:    key,
		HasHTTPS:  hasSSLServerBlock(string(b)),
		Mode:      "block",
	}, nil
}

// hasSSLServerBlock 判断站点配置中是否包含 HTTPS 监听（443 或带 ssl 参数的 listen，或配置了证书）。
// 兼容 KWAF 改写后的 listen 127.0.0.1:18443 ssl 形式。
func hasSSLServerBlock(content string) bool {
	for _, raw := range strings.Split(content, "\n") {
		code := raw
		if idx := strings.Index(code, "#"); idx >= 0 {
			code = code[:idx]
		}
		m := reListenLine.FindStringSubmatch(strings.TrimSpace(code))
		if m == nil {
			continue
		}
		port, isSSL, ok := parseListenPort(m[1])
		if ok && (isSSL || port == 443) {
			return true
		}
	}
	return reSSLCert.MatchString(content)
}
