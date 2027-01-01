package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupRestoreSandbox(t *testing.T) (string, string) {
	t.Helper()
	tmp := t.TempDir()
	vhost := filepath.Join(tmp, "vhost")
	backup := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(vhost, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backup, 0755); err != nil {
		t.Fatal(err)
	}
	oldVhost, oldBackup, oldCfg := VhostDir, BackupDir, DefaultConfigPath
	VhostDir, BackupDir, DefaultConfigPath = vhost, backup, filepath.Join(tmp, "config.json")
	t.Cleanup(func() {
		VhostDir, BackupDir, DefaultConfigPath = oldVhost, oldBackup, oldCfg
	})
	t.Setenv("KWAF_NGINX_BIN", "none")
	return vhost, backup
}

func TestRestoreAllPreservesHTTPSForHTTPOnlyVhost(t *testing.T) {
	vhost, backup := setupRestoreSandbox(t)
	certDir := filepath.Join(filepath.Dir(vhost), "cert", "kuma2.cn")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}
	// 生成泛域名证书并放到宝塔证书目录（验证通过 BT cert 目录兜底发现证书）
	wildCert, wildKey := genTestCertPair(t, certDir, "wild", []string{"kuma2.cn", "*.kuma2.cn"}, nil, time.Now().Add(72*time.Hour))
	os.Rename(wildCert, filepath.Join(certDir, "fullchain.pem"))
	os.Rename(wildKey, filepath.Join(certDir, "privkey.pem"))
	wildCert = filepath.Join(certDir, "fullchain.pem")
	wildKey = filepath.Join(certDir, "privkey.pem")

	// 已过期 IP 证书：放在默认 server 中，必须被证书池过滤掉
	expIPCert, expIPKey := genTestCertPair(t, t.TempDir(), "expired_ip", nil, []string{"154.94.237.114"}, time.Now().Add(-time.Hour))
	ipConf := "server {\n    listen 443 ssl;\n    server_name 154.94.237.114;\n    ssl_certificate " + expIPCert + ";\n    ssl_certificate_key " + expIPKey + ";\n}\n"
	os.WriteFile(filepath.Join(vhost, "154.94.237.114.conf"), []byte(ipConf), 0644)

	// 专用证书：供另一个子域选择时优先于泛域名证书
	specCert, specKey := genTestCertPair(t, t.TempDir(), "specific", []string{"app.kuma2.cn"}, nil, time.Now().Add(72*time.Hour))
	cfgJSON := `{"sites":{"app.kuma2.cn":{"name":"app.kuma2.cn","domains":["app.kuma2.cn"],"ssl_cert":"` + specCert + `","ssl_key":"` + specKey + `"}}}`
	os.WriteFile(DefaultConfigPath, []byte(cfgJSON), 0600)

	// 1) 纯 HTTP 站点：原始备份只有 listen 80，接管后的当前文件监听 18080
	httpOnlyOrig := "server\n{\n    listen 80;\n    server_name waf.kuma2.cn;\n    root /www/wwwroot/waf.kuma2.cn;\n}\n"
	httpOnlyManaged := strings.Replace(httpOnlyOrig, "listen 80;", "listen 127.0.0.1:18080;", 1)
	wafPath := filepath.Join(vhost, "waf.kuma2.cn.conf")
	os.WriteFile(wafPath, []byte(httpOnlyManaged), 0644)
	bakHTTP := filepath.Join(backup, "orig_http.conf")
	os.WriteFile(bakHTTP, []byte(httpOnlyOrig), 0644)

	// 2) 本身已有 SSL 的站点：备份自带 443 SSL 与证书，恢复后保持原样
	sslOrig := "server\n{\n    listen 80;\n    listen 443 ssl;\n    server_name kuma2.cn;\n    ssl_certificate " + wildCert + ";\n    ssl_certificate_key " + wildKey + ";\n}\n"
	sslManaged := strings.Replace(sslOrig, "listen 443 ssl;", "listen 127.0.0.1:18443 ssl;", 1)
	kumaPath := filepath.Join(vhost, "kuma2.cn.conf")
	os.WriteFile(kumaPath, []byte(sslManaged), 0644)
	bakSSL := filepath.Join(backup, "orig_ssl.conf")
	os.WriteFile(bakSSL, []byte(sslOrig), 0600)

	// 3) 另一个 HTTP-only 站点 app.kuma2.cn：应优先选专用证书而不是泛域名证书
	appOrig := "server\n{\n    listen 80;\n    server_name app.kuma2.cn;\n}\n"
	appPath := filepath.Join(vhost, "app.kuma2.cn.conf")
	os.WriteFile(appPath, []byte(appOrig), 0644)
	bakApp := filepath.Join(backup, "orig_app.conf")
	os.WriteFile(bakApp, []byte(appOrig), 0644)

	manifest := map[string]string{wafPath: bakHTTP, kumaPath: bakSSL, appPath: bakApp}
	nm := NewNginxManager()
	if err := nm.saveManifest(manifest); err != nil {
		t.Fatal(err)
	}

	res, err := nm.RestoreAll()
	if err != nil {
		t.Fatalf("RestoreAll error: %v (%v)", err, res)
	}
	hp, _ := res["https_preserved"].([]string)
	if len(hp) != 2 {
		t.Fatalf("expected 2 https_preserved sites, got %v (%v)", res["https_preserved"], res)
	}

	gotWAF, _ := os.ReadFile(wafPath)
	wafStr := string(gotWAF)
	if !strings.Contains(wafStr, "listen 80;") || !strings.Contains(wafStr, "listen 443 ssl;") {
		t.Fatalf("waf vhost should listen on both 80 and 443 ssl:\n%s", wafStr)
	}
	if !strings.Contains(wafStr, "ssl_certificate "+wildCert+";") || !strings.Contains(wafStr, "ssl_certificate_key "+wildKey+";") {
		t.Fatalf("waf vhost missing wildcard cert directives:\n%s", wafStr)
	}
	if strings.Contains(wafStr, expIPCert) {
		t.Fatalf("expired default IP certificate must never be selected:\n%s", wafStr)
	}

	gotApp, _ := os.ReadFile(appPath)
	if !strings.Contains(string(gotApp), "ssl_certificate "+specCert+";") {
		t.Fatalf("app vhost should prefer its specific cert over wildcard:\n%s", gotApp)
	}

	// 再次接管往返测试：注入后的配置必须能被 rewriteVhostContent 平滑改写且不重复监听
	rewritten, _ := rewriteVhostContent(wafStr, 18080, 18443)
	if !strings.Contains(rewritten, "listen 127.0.0.1:18080;") || !strings.Contains(rewritten, "listen 127.0.0.1:18443 ssl;") {
		t.Fatalf("round-trip rewrite ports unexpected:\n%s", rewritten)
	}
	if strings.Count(rewritten, "listen 127.0.0.1:18443") != 1 {
		t.Fatalf("round-trip produced duplicate 18443 listeners:\n%s", rewritten)
	}
	// 再次交还（已含 SSL 监听）：必须幂等，不重复注入
	if again, supp := supplementHTTPOnlyVhostSSL(wafStr, &sslCertCandidate{certPath: wildCert, keyPath: wildKey}); supp || again != wafStr {
		t.Fatalf("supplement must be idempotent when 443 SSL already present")
	}

	// 原有 SSL 站点恢复内容与原备份完全一致
	gotKuma, _ := os.ReadFile(kumaPath)
	if string(gotKuma) != sslOrig {
		t.Fatalf("existing SSL vhost should restore byte-for-byte:\n%s", gotKuma)
	}
}

func TestRestoreAllSkipsSupplementWithoutMatchingValidCert(t *testing.T) {
	vhost, backup := setupRestoreSandbox(t)
	// 只有一张过期证书且 SAN 也不匹配
	expCert, expKey := genTestCertPair(t, t.TempDir(), "bad", []string{"other.org"}, nil, time.Now().Add(-2*time.Hour))
	unrelated := "server {\n    listen 443 ssl;\n    server_name unrelated.test;\n    ssl_certificate " + expCert + ";\n    ssl_certificate_key " + expKey + ";\n}\n"
	os.WriteFile(filepath.Join(vhost, "unrelated.test.conf"), []byte(unrelated), 0644)

	orig := "server\n{\n    listen 80;\n    server_name waf.example.com;\n}\n"
	cur := strings.Replace(orig, "listen 80;", "listen 127.0.0.1:18080;", 1)
	p := filepath.Join(vhost, "waf.example.com.conf")
	os.WriteFile(p, []byte(cur), 0644)
	bak := filepath.Join(backup, "orig.conf")
	os.WriteFile(bak, []byte(orig), 0644)

	nm := NewNginxManager()
	if err := nm.saveManifest(map[string]string{p: bak}); err != nil {
		t.Fatal(err)
	}
	res, err := nm.RestoreAll()
	if err != nil {
		t.Fatalf("RestoreAll should still succeed without matching cert: %v", err)
	}
	if hp, _ := res["https_preserved"].([]string); len(hp) != 0 {
		t.Fatalf("expected no https_preserved, got %v", hp)
	}
	got, _ := os.ReadFile(p)
	if string(got) != orig {
		t.Fatalf("without valid matching cert, vhost should restore original unchanged:\n%s", got)
	}
}
