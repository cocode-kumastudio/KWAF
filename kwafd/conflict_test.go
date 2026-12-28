package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// setupConflictSandbox 构造一个带官方 WAF 钩子的隔离沙箱目录，不触碰宿主机真实配置。
func setupConflictSandbox(t *testing.T) (*ConflictManager, string, string) {
	t.Helper()
	root := t.TempDir()
	ngConfDir := filepath.Join(root, "www/server/nginx/conf")
	vhostDir := filepath.Join(root, "www/server/panel/vhost/nginx")
	btwafDir := filepath.Join(root, "www/server/btwaf")
	for _, d := range []string{ngConfDir, vhostDir, btwafDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	mainConf := `user www www;
http {
    lua_package_path "/www/server/btwaf/?.lua;";
    include /www/server/panel/vhost/nginx/*.conf;
}
`
	writeTestFile(t, filepath.Join(ngConfDir, "nginx.conf"), mainConf)

	btwafHook := `lua_shared_dict btwaf 10m;
init_by_lua_file /www/server/btwaf/init.lua;
access_by_lua_file /www/server/btwaf/waf.lua;
body_filter_by_lua_file /www/server/btwaf/body.lua;
`
	writeTestFile(t, filepath.Join(vhostDir, "btwaf.conf"), btwafHook)

	// 混合行：同一行里既有业务 listen/server_name 也有 btwaf 的 access_by_lua
	siteConf := `server {
    listen 80; access_by_lua_file /www/server/btwaf/waf.lua; server_name demo.example.com;
    location / { proxy_pass http://127.0.0.1:9000; }
}
`
	writeTestFile(t, filepath.Join(vhostDir, "site.conf"), siteConf)

	// 官方业务开关关闭（open=false）但 Nginx 钩子仍在挂载的场景
	writeTestFile(t, filepath.Join(btwafDir, "config.json"), `{"open":false}`)
	writeTestFile(t, filepath.Join(btwafDir, "waf.lua"), "-- official waf lua")

	// 假 nginx：把调用参数追加到日志文件；-t 时若遇到指定坏标记则失败；其余退出 0
	fakeBin := filepath.Join(root, "fake-nginx.sh")
	logFile := filepath.Join(root, "nginx-calls.log")
	script := `#!/usr/bin/env bash
echo "$@" >> "` + logFile + `"
if [ "${1:-}" = "-t" ]; then
  if [ -f "` + root + `/fail_nginx_test" ]; then
    echo "fake nginx syntax error" >&2
    exit 1
  fi
  echo "nginx: configuration file test is successful"
  exit 0
fi
exit 0
`
	writeTestFile(t, fakeBin, script)
	if err := os.Chmod(fakeBin, 0755); err != nil {
		t.Fatal(err)
	}

	cm := NewConflictManager()
	cm.root = root
	cm.nginxBin = fakeBin
	cm.runCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		base := filepath.Base(name)
		if base == "ss" || base == "netstat" || base == "docker" || base == "systemctl" {
			return "", nil
		}
		return defaultCommandRunner(ctx, name, args...)
	}
	return cm, root, logFile
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestStatementParsingAndBTWAFMatcher(t *testing.T) {
	line := `listen 80; access_by_lua_file /www/server/btwaf/waf.lua; server_name "a;b.example.com";`
	stmts := splitNginxStatements(stripNginxComment(line))
	if len(stmts) != 3 {
		t.Fatalf("期望切分出 3 条语句，实际 %d: %#v", len(stmts), stmts)
	}
	if isBTWAFStatement(stmts[0], false) || isBTWAFStatement(stmts[2], false) {
		t.Fatalf("非 btwaf 语句被误判: %#v", stmts)
	}
	if !isBTWAFStatement(stmts[1], false) {
		t.Fatalf("btwaf 语句未识别: %q", stmts[1])
	}
	// 注释掉的钩子不应识别
	if strings.TrimSpace(stripNginxComment(`  # access_by_lua_file /www/server/btwaf/waf.lua;`)) != "" {
		t.Fatal("注释剥离失败")
	}
}

func TestQuarantineAndRestorePreservesMixedLinesAndPostEdits(t *testing.T) {
	cm, root, logFile := setupConflictSandbox(t)

	scanBefore := cm.Scan(true)
	if !scanBefore.Btwaf.HooksActive || scanBefore.Btwaf.ConfigOpen == nil || *scanBefore.Btwaf.ConfigOpen != false {
		t.Fatalf("扫描未正确识别「open=false 但钩子挂载中」状态: %+v", scanBefore.Btwaf)
	}
	if scanBefore.Btwaf.Quarantined {
		t.Fatal("初始不应为已隔离")
	}
	if scanBefore.BlockerCount == 0 {
		t.Fatal("活动 btwaf 钩子应计为 blocker")
	}

	// 1. 错误口令不做任何改动
	bad := cm.QuarantineBTWAF("确认", false)
	if bad.OK {
		t.Fatal("错误确认口令不应通过")
	}
	if _, err := os.Stat(filepath.Join(root, "www/server/panel/vhost/nginx/btwaf.conf")); err != nil {
		t.Fatal("错误口令不应移动 btwaf.conf")
	}

	// 2. 正确口令隔离
	res := cm.QuarantineBTWAF(ConfirmQuarantine, false)
	if !res.OK {
		t.Fatalf("隔离失败: %s", res.Error)
	}
	vhostDir := filepath.Join(root, "www/server/panel/vhost/nginx")
	if _, err := os.Stat(filepath.Join(vhostDir, "btwaf.conf")); !os.IsNotExist(err) {
		t.Fatal("专用 btwaf.conf 应被移出活动目录")
	}
	siteAfterQ, _ := os.ReadFile(filepath.Join(vhostDir, "site.conf"))
	if !strings.Contains(string(siteAfterQ), "listen 80;") || !strings.Contains(string(siteAfterQ), "server_name demo.example.com;") {
		t.Fatalf("混合行中的非 btwaf 语句丢失: %s", siteAfterQ)
	}
	if !strings.Contains(string(siteAfterQ), quarantineTokenPrefix) {
		t.Fatalf("混合行缺少隔离标记: %s", siteAfterQ)
	}
	ngMainAfterQ, _ := os.ReadFile(filepath.Join(root, "www/server/nginx/conf/nginx.conf"))
	if strings.Contains(stripNginxComment(string(ngMainAfterQ)), "/www/server/btwaf") {
		t.Fatalf("nginx.conf 中 btwaf 语句未注释: %s", ngMainAfterQ)
	}

	// 隔离后模拟 KWAF 改写 listen 端口（恢复时不能被旧备份冲掉）
	editedSite := strings.Replace(string(siteAfterQ), "listen 80;", "listen 18080;", 1)
	writeTestFile(t, filepath.Join(vhostDir, "site.conf"), editedSite)

	scanMid := cm.Scan(false)
	if scanMid.Btwaf.HooksActive || !scanMid.Btwaf.Quarantined {
		t.Fatalf("隔离后状态异常: %+v", scanMid.Btwaf)
	}
	if reasons := cm.blockingTakeoverReasons(); len(reasons) != 0 {
		t.Fatalf("隔离后不应再有接管阻断: %v", reasons)
	}

	// 错误口令恢复应拒绝
	if cm.RestoreBTWAF("确认", "manual").OK {
		t.Fatal("恢复错误口令不应通过")
	}

	// 3. 正确恢复：原行字节级还原，且后续端口改动保留
	rres := cm.RestoreBTWAF(ConfirmRestore, "unit_test")
	if !rres.OK {
		t.Fatalf("恢复失败: %s (errors=%v)", rres.Error, rres.Errors)
	}
	siteRestored, _ := os.ReadFile(filepath.Join(vhostDir, "site.conf"))
	if !strings.Contains(string(siteRestored), "listen 18080;") {
		t.Fatalf("恢复把后续端口改动覆盖了: %s", siteRestored)
	}
	if !strings.Contains(string(siteRestored), "access_by_lua_file /www/server/btwaf/waf.lua;") {
		t.Fatalf("btwaf 行未恢复: %s", siteRestored)
	}
	if strings.Contains(string(siteRestored), quarantineTokenPrefix) {
		t.Fatalf("恢复后仍残留标记: %s", siteRestored)
	}
	if _, err := os.Stat(filepath.Join(vhostDir, "btwaf.conf")); err != nil {
		t.Fatal("btwaf.conf 未恢复回原位置")
	}

	// 确认假 nginx 至少执行过 -t 和 -s reload
	lb, _ := os.ReadFile(logFile)
	calls := string(lb)
	if !strings.Contains(calls, "-t") || !strings.Contains(calls, "-s reload") {
		t.Fatalf("nginx 校验或重载未被调用:\n%s", calls)
	}
}

func TestQuarantineRollbackOnNginxTestFailure(t *testing.T) {
	cm, root, _ := setupConflictSandbox(t)
	writeTestFile(t, filepath.Join(root, "fail_nginx_test"), "1")

	res := cm.QuarantineBTWAF(ConfirmQuarantine, false)
	if res.OK {
		t.Fatal("nginx -t 失败时隔离必须失败并回滚")
	}
	vhostDir := filepath.Join(root, "www/server/panel/vhost/nginx")
	if _, err := os.Stat(filepath.Join(vhostDir, "btwaf.conf")); err != nil {
		t.Fatal("回滚后 btwaf.conf 应仍在原位置")
	}
	siteB, _ := os.ReadFile(filepath.Join(vhostDir, "site.conf"))
	if strings.Contains(string(siteB), quarantineTokenPrefix) {
		t.Fatalf("回滚后不应残留隔离标记: %s", siteB)
	}
	if cm.loadActiveManifest() != nil {
		t.Fatal("首次隔离失败回滚后不应保留 active 指针")
	}
}

func TestRestoreBlockedWhenNewFileReappearsAndAppendQuarantine(t *testing.T) {
	cm, root, _ := setupConflictSandbox(t)
	if r := cm.QuarantineBTWAF(ConfirmQuarantine, false); !r.OK {
		t.Fatalf("首次隔离失败: %s", r.Error)
	}
	vhostDir := filepath.Join(root, "www/server/panel/vhost/nginx")
	// 模拟宝塔“修复/重装”官方 WAF 后重新生成不同内容的钩子
	writeTestFile(t, filepath.Join(vhostDir, "btwaf.conf"), "lua_shared_dict btwaf_new 5m;\n")

	// 直接恢复应预检拒绝且不覆盖新文件
	r1 := cm.RestoreBTWAF(ConfirmRestore, "test")
	if r1.OK {
		t.Fatal("原路径存在不同内容的新文件时不应静默覆盖")
	}
	cur, _ := os.ReadFile(filepath.Join(vhostDir, "btwaf.conf"))
	if string(cur) != "lua_shared_dict btwaf_new 5m;\n" {
		t.Fatalf("预检阶段不得改动现有文件: %s", cur)
	}
	if m := cm.loadActiveManifest(); m == nil || m.Status != "restore_blocked" {
		t.Fatalf("restore_blocked 状态应保留 active 指针: %+v", m)
	}

	// 追加隔离：把新重新生成的钩子也隔离进同一清单
	q2 := cm.QuarantineBTWAF(ConfirmQuarantine, false)
	if !q2.OK {
		t.Fatalf("追加隔离失败: %s", q2.Error)
	}
	if _, err := os.Stat(filepath.Join(vhostDir, "btwaf.conf")); !os.IsNotExist(err) {
		t.Fatal("追加隔离后新生成的 btwaf.conf 也应被移出")
	}

	// 现在恢复应成功（同一路径取最后一条移动记录）
	r2 := cm.RestoreBTWAF(ConfirmRestore, "test")
	if !r2.OK {
		t.Fatalf("追加隔离后恢复失败: %s (errors=%v)", r2.Error, r2.Errors)
	}
	cur2, _ := os.ReadFile(filepath.Join(vhostDir, "btwaf.conf"))
	if string(cur2) != "lua_shared_dict btwaf_new 5m;\n" {
		t.Fatalf("应恢复最后一条移动记录的内容: %s", cur2)
	}
}

func TestManualRestoreScriptIndependentOfDaemon(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("无 bash，跳过独立恢复脚本测试")
	}
	cm, root, _ := setupConflictSandbox(t)
	if r := cm.QuarantineBTWAF(ConfirmQuarantine, false); !r.OK {
		t.Fatalf("隔离失败: %s", r.Error)
	}
	vhostDir := filepath.Join(root, "www/server/panel/vhost/nginx")
	// 隔离后修改同一行的 listen 端口，验证独立脚本合并恢复时也不覆盖新端口
	sitePath := filepath.Join(vhostDir, "site.conf")
	sb, _ := os.ReadFile(sitePath)
	writeTestFile(t, sitePath, strings.Replace(string(sb), "listen 80;", "listen 18080;", 1))
	dir := cm.manifestDirFS(cm.loadActiveManifest())
	scriptPath := filepath.Join(dir, "manual_restore.sh")
	cmd := exec.Command("bash", scriptPath, "--root", root)
	cmd.Env = append(os.Environ(), "KWAF_NGINX_BIN="+cm.nginxBin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("manual_restore.sh 执行失败: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(vhostDir, "btwaf.conf")); err != nil {
		t.Fatal("独立脚本未恢复 btwaf.conf")
	}
	siteB, _ := os.ReadFile(filepath.Join(vhostDir, "site.conf"))
	if !strings.Contains(string(siteB), "access_by_lua_file /www/server/btwaf/waf.lua;") {
		t.Fatalf("独立脚本未还原混合行 btwaf 语句:\n%s", siteB)
	}
	if !strings.Contains(string(siteB), "listen 18080;") {
		t.Fatalf("独立脚本覆盖了隔离后的端口改动:\n%s", siteB)
	}
}

func TestReconcileBlockedByActiveBTWAFHooks(t *testing.T) {
	cm, _, _ := setupConflictSandbox(t)
	old := globalConflictManager
	globalConflictManager = cm
	defer func() { globalConflictManager = old }()

	nm := NewNginxManager()
	cfg := DefaultConfig()
	cfg.ProxyEnabled = true
	cfg.NginxManaged = true
	_, err := nm.Reconcile(cfg)
	if err == nil || !strings.Contains(err.Error(), "btwaf") {
		t.Fatalf("活动 btwaf 钩子应阻断 Reconcile 并提示 btwaf，实际: %v", err)
	}
}

func TestExtraWAFAndDirectiveChecks(t *testing.T) {
	cm, root, _ := setupConflictSandbox(t)
	modContent := `modsecurity on;
lua_package_path "/opt/other/?.lua";
`
	// 直接放 vhost 目录，被 nginx.conf 的 *.conf 通配加载
	writeTestFile(t, filepath.Join(root, "www/server/panel/vhost/nginx/00-modsec.conf"), modContent)

	res := cm.Scan(false)
	foundModSec := false
	foundPkgPath := false
	for _, it := range res.Items {
		if it.ID == "modsecurity_nginx" {
			foundModSec = true
		}
		if it.ID == "lua_package_path_multi" {
			foundPkgPath = true
		}
	}
	if !foundModSec || !foundPkgPath {
		t.Fatalf("附加 WAF/多 lua_package_path 检测未命中: modsec=%v pkg=%v items=%+v", foundModSec, foundPkgPath, res.Items)
	}
}

func TestQuarantineConfirmConstantValue(t *testing.T) {
	if ConfirmQuarantine != "确认隔离" || ConfirmRestore != "确认恢复" {
		t.Fatalf("确认口令常量被意外改动")
	}
}
