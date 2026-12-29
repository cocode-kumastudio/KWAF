package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// 网站连续运行保护（良心兜底）：
// 1) 一键临时直通 Nginx：释放 80/443 并从备份恢复 Nginx 原配置，kwafd 与面板保留运行但完全不接管流量；
// 2) 外部看门狗（systemd timer / cron 调用 scripts/watchdog.sh）：进程崩溃、OOM、卡死或端口失联时，
//    调用 kwafd --emergency-restore 在秒级把 80/443 交还 Nginx 并持久标记为直连模式，防止服务反复重启抢端口抖动。

func (a *App) setManualBypass(enable bool) (map[string]interface{}, error) {
	if !enable {
		next := cloneConfig(a.getConfig())
		next.ManualBypass = false
		next.SkipPrecheckOnce = false
		if findNginxBinary() != "" && len(next.Sites) > 0 {
			next.ProxyEnabled = true
			next.NginxManaged = true
		} else {
			return map[string]interface{}{
				"ok": false, "manual_bypass": false,
				"error": "当前未检测到 Nginx 或未添加受保护站点，未自动恢复端口接管；可在「站点防护」手动开启站点",
			}, errors.New("未满足恢复接管条件（无受保护站点或 Nginx）")
		}
		res, err := a.applyNewConfigWithRollout(next, "退出临时直连并恢复 KWAF 接管")
		if err != nil {
			return res, err
		}
		res["manual_bypass"] = false
		res["msg"] = "已退出临时直连模式，KWAF 已重新接管 80/443 并启用全部防护"
		a.writeWatchdogLog("INFO 手动恢复 KWAF 端口接管")
		return res, nil
	}

	a.applyMu.Lock()
	defer a.applyMu.Unlock()

	next := cloneConfig(a.getConfig())
	next.ProxyEnabled = false
	next.NginxManaged = false
	next.ManualBypass = true

	// 先停掉 kwafd 对 80/443 的监听，释放端口给 Nginx
	_ = a.proxy.Apply(next)
	restoreInfo, restoreErr := a.nginx.RestoreAll()
	nginxUpErr := ensureNginxServingPublic()

	a.mu.Lock()
	a.cfg = next
	a.mu.Unlock()
	if err := saveJSONAtomic(DefaultConfigPath, next, 0600); err != nil {
		log.Printf("[kwafd] 保存临时直通配置失败: %v", err)
	}
	adv := a.getAdv()
	if adv != nil && adv.cluster != nil {
		adv.cluster.ApplyConfig(next)
	}

	msg := "已切换到 Nginx 直连模式：80/443 已交还 Nginx，KWAF 面板与守护进程保留运行，可随时一键恢复防护"
	if restoreErr != nil || nginxUpErr != nil {
		msg = "已尝试切换直连模式，但存在告警：" + strings.TrimSpace(lerrStr(restoreErr)+" "+lerrStr(nginxUpErr))
	}
	a.writeWatchdogLog("INFO 手动切换至 Nginx 直连模式：" + msg)
	res := map[string]interface{}{
		"ok":            restoreErr == nil && nginxUpErr == nil,
		"manual_bypass": true,
		"proxy_stopped": true,
		"restore":       restoreInfo,
		"msg":           msg,
	}
	if nginxUpErr != nil {
		res["error"] = lerrStr(nginxUpErr)
	}
	return res, nil
}

func (a *App) writeWatchdogLog(line string) {
	p := dataFilePath("watchdog.log")
	_ = os.MkdirAll(filepath.Dir(p), 0755)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), line)
}

func tailTextFile(path string, maxLines int) []string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return []string{}
	}
	if len(b) > 32768 {
		b = b[len(b)-32768:]
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines
}

func getBypassStatus(a *App) map[string]interface{} {
	cfg := a.getConfig()
	stPath := dataFilePath("watchdog_status.json")
	var wdStatus map[string]interface{}
	if b, err := os.ReadFile(stPath); err == nil {
		_ = json.Unmarshal(b, &wdStatus)
	}
	watchdogInstalled := false
	if fi, err := os.Stat("/etc/systemd/system/kwaf-watchdog.timer"); err == nil && !fi.IsDir() {
		watchdogInstalled = true
	}
	return map[string]interface{}{
		"ok":                 true,
		"manual_bypass":      cfg.ManualBypass,
		"proxy_enabled":      cfg.ProxyEnabled && !cfg.ManualBypass,
		"nginx_managed":      cfg.NginxManaged,
		"protected_sites":    len(cfg.Sites),
		"watchdog_installed": watchdogInstalled,
		"watchdog_status":    wdStatus,
		"watchdog_log_tail":  tailTextFile(dataFilePath("watchdog.log"), 10),
	}
}

// ensureNginxServingPublic 确保恢复后 Nginx 正常运行并监听 80 端口；若 Nginx 进程未运行则直接拉起
func ensureNginxServingPublic() error {
	nginxBin := findNginxBinary()
	if nginxBin == "" {
		return errors.New("未找到 Nginx 二进制")
	}
	probe80 := func() bool {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:80", 600*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		return false
	}
	if probe80() {
		return nil
	}
	// 先做一次语法检查，避免带着坏配置启动
	if _, err := runNginxCmd(10, nginxBin, "-t"); err != nil {
		return fmt.Errorf("Nginx 配置校验失败: %v", err)
	}
	// 尝试直接启动 nginx（未运行时）；若已运行无监听端口，则 -s reload 或 restart
	_, _ = runNginxCmd(15, nginxBin)
	if !probe80() {
		_, _ = runNginxCmd(10, nginxBin, "-s", "reload")
	}
	if !probe80() && commandExists("systemctl") {
		_ = exec.Command("systemctl", "start", "nginx.service").Run()
	}
	for i := 0; i < 12; i++ {
		if probe80() {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("已恢复 Nginx 配置，但 127.0.0.1:80 暂未探测到监听，请执行 kwaf status 检查 Nginx")
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// runEmergencyRestoreCLI 紧急离线恢复模式：不启动代理、不加载规则引擎，直接把 80/443 交还 Nginx 并持久标记直连
func runEmergencyRestoreCLI() int {
	cfg, err := loadConfig(DefaultConfigPath)
	if err != nil {
		cfg = DefaultConfig()
	}
	cfg.ProxyEnabled = false
	cfg.NginxManaged = false
	cfg.ManualBypass = true
	cfg.SkipPrecheckOnce = false
	saveErr := saveJSONAtomic(DefaultConfigPath, cfg, 0600)

	nm := NewNginxManager()
	restoreInfo, restoreErr := nm.RestoreAll()
	upErr := ensureNginxServingPublic()

	// 同时写入看门狗日志，方便面板展示
	if b, e := json.Marshal(map[string]interface{}{
		"time":   time.Now().Format("2006-01-02 15:04:05"),
		"action": "emergency_restore_cli",
		"ok":     restoreErr == nil && upErr == nil && saveErr == nil,
	}); e == nil {
		_ = saveJSONAtomic(dataFilePath("watchdog_status.json"), json.RawMessage(b), 0644)
	}

	out := map[string]interface{}{
		"ok":            restoreErr == nil && upErr == nil && saveErr == nil,
		"manual_bypass": true,
		"restore":       restoreInfo,
	}
	if saveErr != nil {
		out["save_error"] = saveErr.Error()
	}
	if restoreErr != nil {
		out["restore_error"] = restoreErr.Error()
	}
	if upErr != nil {
		out["nginx_error"] = upErr.Error()
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	if out["ok"].(bool) {
		return 0
	}
	return 1
}
