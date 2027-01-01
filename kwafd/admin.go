package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"
)

var auditMu sync.Mutex

func cloneConfig(cfg *Config) *Config {
	b, _ := json.Marshal(cfg)
	var out Config
	_ = json.Unmarshal(b, &out)
	return &out
}

func mergeConfigJSON(base *Config, patch []byte) (*Config, error) {
	next := cloneConfig(base)
	curBytes, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(curBytes, &m); err != nil {
		return nil, err
	}
	var incoming map[string]interface{}
	if err := json.Unmarshal(patch, &incoming); err != nil {
		return nil, errors.New("JSON 格式错误: " + err.Error())
	}
	for k, v := range incoming {
		m[k] = v
	}
	merged, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(merged, next); err != nil {
		return nil, errors.New("配置字段类型错误: " + err.Error())
	}
	if err := next.Normalize(); err != nil {
		return nil, err
	}
	return next, nil
}

func (a *App) applyNewConfig(next *Config) (map[string]interface{}, error) {
	return a.applyNewConfigWithRollout(next, "配置热更新")
}

func (a *App) applyNewConfigWithRollout(next *Config, reason string) (map[string]interface{}, error) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	adv := a.getAdv()
	if adv != nil && adv.rollout != nil {
		adv.rollout.beforeApply(a, next, reason)
	}
	return a.applyConfigCore(next)
}

// applyConfigCore 执行配置切换核心流程；调用方须已持有 applyMu 或确认不会并发冲突（回滚路径使用）
func (a *App) applyConfigCore(next *Config) (map[string]interface{}, error) {
	if err := next.Normalize(); err != nil {
		return nil, err
	}
	prefixes, err := compilePrefixes(next.Whitelist)
	if err != nil {
		return nil, fmt.Errorf("白名单解析失败: %v", err)
	}
	blockPrefixes, err := compilePrefixes(next.BlockCIDRs)
	if err != nil {
		return nil, fmt.Errorf("黑名单网段解析失败: %v", err)
	}
	trustedPrefixes, err := compilePrefixes(next.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("可信代理解析失败: %v", err)
	}
	skipPrecheck := next.SkipPrecheckOnce
	next.SkipPrecheckOnce = false // 一次性标志不写入运行配置与磁盘文件
	if next.ProxyEnabled {
		next.ManualBypass = false
	} else if next.ManualBypass {
		next.ProxyEnabled = false
		next.NginxManaged = false
	}

	box, err := a.engine.CompileOnly(next, nil)
	if err != nil {
		return nil, err
	}

	oldCfg := a.getConfig()
	// 规则更新前正常流量回放预检：发现 VirtualPatches 规则集变化且新增误报率超阈值时拒绝切换（尚未改动端口与线上引擎）
	if !skipPrecheck && oldCfg != nil && !reflect.DeepEqual(oldCfg.VirtualPatches, next.VirtualPatches) {
		rep := runNormalTrafficPrecheck(a, box, next.Advanced.UpdatePrecheckMaxFP, false)
		a.appendFPSampleRegression(rep, box, false)
		if ok, _ := rep["passed"].(bool); !ok {
			return nil, precheckErrorMessage(rep)
		}
	}
	var reconcileInfo map[string]interface{}
	if next.ProxyEnabled && next.NginxManaged && (!oldCfg.ProxyEnabled || !oldCfg.NginxManaged) {
		scan := a.getConflicts().Scan(true)
		var blockers []string
		for _, it := range scan.Items {
			if it.Active && it.Severity == "blocker" && it.ID != "nginx_missing" {
				blockers = append(blockers, "【"+it.Name+"】"+it.Summary)
			}
		}
		if len(blockers) > 0 {
			return nil, fmt.Errorf("冲突检测发现 %d 项阻断项，为防止与其他 WAF 或端口服务冲突，已拒绝开启防护接管（可到「全局设置 → 冲突检测」查看详情并处理）：\n- %s", len(blockers), strings.Join(blockers, "\n- "))
		}
	}
	if next.ProxyEnabled && next.NginxManaged {
		reconcileInfo, err = a.nginx.Reconcile(next)
		if err != nil {
			return nil, fmt.Errorf("Nginx 端口接管未完成，未切换防护配置: %v", err)
		}
	}

	if err := a.proxy.Apply(next); err != nil {
		_ = a.proxy.Apply(oldCfg)
		if next.ProxyEnabled && !oldCfg.ProxyEnabled {
			_, _ = a.nginx.RestoreAll()
		}
		return nil, err
	}

	a.engine.Swap(box)
	if serr := a.engine.ApplyShadow(next); serr != nil {
		log.Printf("[kwafd] 影子规则盒编译失败（不影响主防护规则）: %v", serr)
	}
	a.getMetrics().Apply(next)
	a.prefixMu.Lock()
	a.prefixes = prefixes
	a.blockPrefixes = blockPrefixes
	a.trustedPrefixes = trustedPrefixes
	a.prefixMu.Unlock()
	a.mu.Lock()
	a.cfg = next
	a.mu.Unlock()

	if err := saveJSONAtomic(DefaultConfigPath, next, 0600); err != nil {
		log.Printf("[kwafd] 保存配置文件失败（内存已生效）: %v", err)
	}
	if adv := a.getAdv(); adv != nil {
		adv.cluster.ApplyConfig(next)
	}

	res := map[string]interface{}{"ok": true, "msg": "配置已热生效"}
	if reconcileInfo != nil {
		res["reconcile"] = reconcileInfo
	}
	return res, nil
}

func (a *App) disableAllProtection(clearBans bool) (map[string]interface{}, error) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()

	next := cloneConfig(a.getConfig())
	next.ProxyEnabled = false
	next.NginxManaged = false
	_ = a.proxy.Apply(next)

	restoreInfo, restoreErr := a.nginx.RestoreAll()

	a.mu.Lock()
	a.cfg = next
	a.mu.Unlock()
	if clearBans {
		for _, b := range a.bans.List() {
			a.bans.Remove(b.IP)
		}
	}
	if err := saveJSONAtomic(DefaultConfigPath, next, 0600); err != nil {
		log.Printf("[kwafd] 保存配置失败: %v", err)
	}
	if restoreErr != nil {
		return map[string]interface{}{"ok": false, "proxy_stopped": true, "restore": restoreInfo}, restoreErr
	}
	return map[string]interface{}{
		"ok":            true,
		"proxy_stopped": true,
		"restore":       restoreInfo,
		"msg":           "已关闭 KWAF 流量接管并恢复 Nginx 原配置（服务仍驻留供管理）",
	}, nil
}

func readBodyJSON(r *http.Request, out interface{}) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return errors.New("请求体为空")
	}
	return json.Unmarshal(b, out)
}

func (a *App) startAdminServer() error {
	if err := os.MkdirAll("/run/kwaf", 0750); err != nil {
		return err
	}
	_ = os.Remove(SocketPath)
	ln, err := net.Listen("unix", SocketPath)
	if err != nil {
		return fmt.Errorf("创建管理 Socket 失败: %v", err)
	}
	if err := os.Chmod(SocketPath, 0600); err != nil {
		ln.Close()
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handleAdmin)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(wrapAdminListener(ln)); err != nil && err != http.ErrServerClosed {
			log.Printf("[kwafd] 管理接口退出: %v", err)
		}
	}()
	return nil
}

func (a *App) handleAdmin(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if r.Method == "POST" {
		start := time.Now()
		defer func() {
			auditMu.Lock()
			defer auditMu.Unlock()
			f, err := os.OpenFile(filepath.Join(LogDir, "admin_audit.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				return
			}
			defer f.Close()
			rec := map[string]interface{}{
				"ts":          start.Format(time.RFC3339),
				"path":        path,
				"remote_addr": r.RemoteAddr,
				"duration_ms": time.Since(start).Milliseconds(),
			}
			b, err := json.Marshal(rec)
			if err == nil {
				_, _ = f.Write(append(b, '\n'))
			}
		}()
	}
	switch {
	case path == "/api/health" && r.Method == "GET":
		ok, errStr := a.engine.LastStatus()
		crsVer, ruleFiles, customCount := a.engine.Box().info()
		cfgNow := a.getConfig()
		manualBypass := cfgNow != nil && cfgNow.ManualBypass
		jsonResponse(w, 200, map[string]interface{}{
			"ok":            true,
			"manual_bypass": manualBypass,
			"version":       KWAFDVersion,
			"engine_ok":     ok,
			"engine_error":  errStr,
			"crs_version":   crsVer,
			"crs_files":     ruleFiles,
			"custom_rules":  customCount,
			"uptime_sec":    int64(time.Since(a.startTime).Seconds()),
			"proxy":         a.proxy.Status(),
			"active_bans":   len(a.bans.List()),
		})
		return

	case path == "/api/overview" && r.Method == "GET":
		ok, errStr := a.engine.LastStatus()
		crsVer, ruleFiles, customCount := a.engine.Box().info()
		stats := a.events.Snapshot()
		cfg := a.getConfig()
		sites := make([]*SiteConfig, 0, len(cfg.Sites))
		protectedCount := 0
		for _, s := range cfg.Sites {
			cp := *s
			sites = append(sites, &cp)
			if s.Mode != "off" {
				protectedCount++
			}
		}
		stats["active_bans"] = len(a.bans.List())
		jsonResponse(w, 200, map[string]interface{}{
			"ok":               true,
			"version":          KWAFDVersion,
			"engine_ok":        ok,
			"engine_error":     errStr,
			"crs_version":      crsVer,
			"crs_files":        ruleFiles,
			"custom_rules":     customCount,
			"uptime_sec":       int64(time.Since(a.startTime).Seconds()),
			"proxy":            a.proxy.Status(),
			"nginx":            a.nginx.Status(),
			"sites":            sites,
			"protected_cnt":    protectedCount,
			"manual_bypass":    cfg.ManualBypass,
			"geo_ready":        a.geo.Ready(),
			"server_loc":       a.serverLoc(cfg),
			"stats":            stats,
			"recent_events":    a.events.Query(12, "", "", ""),
			"conflict_summary": a.getConflicts().copySummary(),
		})
		return

	case path == "/api/screen" && r.Method == "GET":
		ok, errStr := a.engine.LastStatus()
		cfg := a.getConfig()
		stats := a.events.Snapshot()
		banList := a.bans.List()
		stats["active_bans"] = len(banList)
		banIPs := make([]string, 0, len(banList))
		for _, b := range banList {
			banIPs = append(banIPs, b.IP)
		}
		protectedCount := 0
		for _, s := range cfg.Sites {
			if s.Mode != "off" {
				protectedCount++
			}
		}
		stats["protected_cnt"] = protectedCount
		jsonResponse(w, 200, map[string]interface{}{
			"ok":            true,
			"version":       KWAFDVersion,
			"ts":            time.Now().Unix(),
			"engine_ok":     ok,
			"engine_error":  errStr,
			"proxy":         a.proxy.Status(),
			"geo_ready":     a.geo.Ready(),
			"server_loc":    a.serverLoc(cfg),
			"stats":         stats,
			"recent_events": a.events.Query(60, "", "", ""),
			"ban_ips":       banIPs,
			"features": map[string]interface{}{
				"auto_ban_enabled":    cfg.AutoBanEnabled,
				"auto_ban_threshold":  cfg.AutoBanThreshold,
				"auto_ban_window_sec": cfg.AutoBanWindowSec,
				"auto_ban_sec":        cfg.AutoBanSec,
				"china_only":          cfg.ChinaOnly,
				"block_countries":     cfg.BlockCountries,
				"block_cidrs":         cfg.BlockCIDRs,
				"block_empty_ua":      cfg.BlockEmptyUA,
				"cc_enabled":          cfg.CCEnabled,
				"scanner_block":       cfg.ScannerBlock,
			},
		})
		return

	case path == "/api/cripc/status" && r.Method == "GET":
		jsonResponse(w, 200, a.getCRIPC().Status(a))
		return

	case path == "/api/cripc/config" && r.Method == "POST":
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		next := cloneConfig(a.getConfig())
		var patchMap map[string]interface{}
		if err := json.Unmarshal(b, &patchMap); err != nil || len(patchMap) == 0 {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "无效的 CRIPC 配置 JSON"})
			return
		}
		baseBytes, _ := json.Marshal(next.CRIPC)
		var m map[string]interface{}
		_ = json.Unmarshal(baseBytes, &m)
		for k, v := range patchMap {
			m[k] = v
		}
		mergedBytes, _ := json.Marshal(m)
		var cc CRIPCConfig
		if err := json.Unmarshal(mergedBytes, &cc); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "配置字段类型错误: " + err.Error()})
			return
		}
		if err := cc.normalize(); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		next.CRIPC = cc
		res, err := a.applyNewConfigWithRollout(next, "CRIPC 风险 IP 库配置更新")
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res["msg"] = "CRIPC 配置已热生效"
		if cc.Enabled {
			a.getCRIPC().TriggerSync()
		}
		jsonResponse(w, 200, res)
		return

	case path == "/api/cripc/sync" && r.Method == "POST":
		cfgNow := a.getConfig().CRIPC
		if !cfgNow.Enabled {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "CRIPC 尚未启用，请先开启并保存后再执行同步"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
		defer cancel()
		m := a.getCRIPC()
		if err := m.SyncNow(ctx, cfgNow); err != nil {
			code := 400
			if err == ErrCRIpcSyncBusy {
				code = 409
			}
			jsonResponse(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res := m.Status(a)
		res["msg"] = "CRIPC 情报同步完成"
		jsonResponse(w, 200, res)
		return

	case path == "/api/cripc/lookup" && r.Method == "GET":
		jsonResponse(w, 200, a.getCRIPC().Lookup(a, r.URL.Query().Get("ip")))
		return

	case path == "/api/cripc/whitelist" && r.Method == "POST":
		var req struct {
			IP string `json:"ip"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "无效的 IP 地址"})
			return
		}
		canon := addr.Unmap().String()
		next := cloneConfig(a.getConfig())
		already := false
		for _, w := range next.Whitelist {
			if strings.TrimSpace(w) == canon {
				already = true
				break
			}
		}
		if !already {
			next.Whitelist = append(next.Whitelist, canon)
			res, err := a.applyNewConfigWithRollout(next, "CRIPC 命中 IP 一键加白")
			if err != nil {
				jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			res["msg"] = canon + " 已加入全局白名单并热生效"
			jsonResponse(w, 200, res)
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": canon + " 已在白名单中"})
		return

	case path == "/api/cripc/report/status" && r.Method == "GET":
		jsonResponse(w, 200, a.getCRIPCReporter().Status(a, r.URL.Query().Get("remote") == "1"))
		return

	case path == "/api/cripc/report/config" && r.Method == "POST":
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		var req struct {
			ReportEnabled     *bool  `json:"report_enabled"`
			ReportURL         string `json:"report_url"`
			ReportIntervalSec int    `json:"report_interval_sec"`
		}
		if err := json.Unmarshal(b, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "无效的社区共享计划配置 JSON"})
			return
		}
		next := cloneConfig(a.getConfig())
		if req.ReportEnabled != nil {
			next.CRIPC.ReportEnabled = *req.ReportEnabled
		}
		if strings.TrimSpace(req.ReportURL) != "" {
			next.CRIPC.ReportURL = strings.TrimSpace(req.ReportURL)
		}
		if req.ReportIntervalSec != 0 {
			next.CRIPC.ReportIntervalSec = req.ReportIntervalSec
		}
		if err := next.CRIPC.normalize(); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := a.applyNewConfigWithRollout(next, "CRIPC 社区共享计划配置更新")
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if next.CRIPC.ReportEnabled {
			rep := a.getCRIPCReporter()
			rep.drainInbox(a, 1000)
			rep.Trigger()
		}
		res["enabled"] = next.CRIPC.ReportEnabled
		res["msg"] = "社区共享计划设置已热生效"
		if next.CRIPC.ReportEnabled {
			res["msg"] = "已加入社区共享计划（Opt-in）：仅上报来源 IP、脱敏攻击类别/规则 ID、时间戳"
		}
		jsonResponse(w, 200, res)
		return

	case path == "/api/cripc/report/revoke" && r.Method == "POST":
		var req struct {
			Disable bool `json:"disable"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
		res := a.getCRIPCReporter().Revoke(a)
		if req.Disable {
			next := cloneConfig(a.getConfig())
			if next.CRIPC.ReportEnabled {
				next.CRIPC.ReportEnabled = false
				applied, err := a.applyNewConfigWithRollout(next, "退出 CRIPC 社区共享计划")
				if err != nil {
					res["ok"] = false
					res["msg"] = "远端贡献已撤销，但本地关闭开关失败: " + err.Error()
				} else {
					for k, v := range applied {
						if k == "msg" {
							continue
						}
						res[k] = v
					}
				}
			}
		}
		jsonResponse(w, 200, res)
		return

	case path == "/api/config" && r.Method == "GET":
		jsonResponse(w, 200, a.getConfig())
		return

	case path == "/api/config" && r.Method == "POST":
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		next, err := mergeConfigJSON(a.getConfig(), b)
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := a.applyNewConfig(next)
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, res)
		return

	case path == "/api/site/enable" && r.Method == "POST":
		var req struct {
			Name         string   `json:"name"`
			Mode         string   `json:"mode"`
			Domains      []string `json:"domains"`
			UpstreamHTTP string   `json:"upstream_http"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		mode := req.Mode
		if mode != "block" && mode != "observe" {
			mode = "block"
		}
		next := cloneConfig(a.getConfig())
		var sc *SiteConfig
		if vh, err := SyncSiteFromVhost(req.Name); err == nil {
			sc = vh
		} else {
			if len(req.Domains) == 0 {
				jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			sc = &SiteConfig{Name: req.Name, Domains: req.Domains, Mode: mode, UpstreamHTTP: req.UpstreamHTTP}
		}
		sc.Mode = mode
		if req.UpstreamHTTP != "" {
			sc.UpstreamHTTP = req.UpstreamHTTP
		}
		if existing, ok := next.Sites[req.Name]; ok {
			if sc.UpstreamHTTP == "" {
				sc.UpstreamHTTP = existing.UpstreamHTTP
			}
			if sc.UpstreamHTTPS == "" {
				sc.UpstreamHTTPS = existing.UpstreamHTTPS
			}
			if sc.UpstreamTimeoutSec == 0 {
				sc.UpstreamTimeoutSec = existing.UpstreamTimeoutSec
			}
			if sc.TechStack == "" {
				sc.TechStack = existing.TechStack
			}
			sc.TechStackPrune = existing.TechStackPrune
		}
		next.Sites[req.Name] = sc
		next.ProxyEnabled = true
		if findNginxBinary() != "" {
			next.NginxManaged = true
		}
		res, err := a.applyNewConfig(next)
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res["site"] = sc
		res["msg"] = fmt.Sprintf("站点 %s 已接入 KWAF（当前模式：%s）", req.Name, modeText(mode))
		jsonResponse(w, 200, res)
		return

	case path == "/api/sites/enable_all" && r.Method == "POST":
		a.handleEnableAllSites(w, r)
		return

	case path == "/api/site/mode" && r.Method == "POST":
		var req struct {
			Name string `json:"name"`
			Mode string `json:"mode"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		next := cloneConfig(a.getConfig())
		s, ok := next.Sites[req.Name]
		if !ok {
			jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "未找到该站点防护记录"})
			return
		}
		if req.Mode != "observe" && req.Mode != "block" && req.Mode != "off" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "模式只能是 observe / block / off"})
			return
		}
		s.Mode = req.Mode
		res, err := a.applyNewConfig(next)
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res["msg"] = "模式已切换为 " + modeText(req.Mode)
		jsonResponse(w, 200, res)
		return

	case path == "/api/site/disable" && r.Method == "POST":
		var req struct {
			Name string `json:"name"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		next := cloneConfig(a.getConfig())
		if s, ok := next.Sites[req.Name]; ok {
			s.Mode = "off"
		}
		activeLeft := 0
		for _, s := range next.Sites {
			if s.Mode != "off" {
				activeLeft++
			}
		}
		if activeLeft == 0 && next.ProxyEnabled {
			res, err := a.disableAllProtection(false)
			if err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": true, "partial": true, "warning": err.Error(), "detail": res})
				return
			}
			res["msg"] = "站点已停用防护，已恢复原端口并交还 Nginx"
			jsonResponse(w, 200, res)
			return
		}
		res, err := a.applyNewConfig(next)
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res["msg"] = "该站点已关闭防护（其他受保护站点不受影响）"
		jsonResponse(w, 200, res)
		return

	case path == "/api/protection/disable_all" && r.Method == "POST":
		var req struct {
			ClearBans bool `json:"clear_bans"`
		}
		_ = readBodyJSON(r, &req)
		res, err := a.disableAllProtection(req.ClearBans)
		if err != nil {
			jsonResponse(w, 500, res)
			return
		}
		jsonResponse(w, 200, res)
		return

	case path == "/api/nginx/reconcile" && r.Method == "POST":
		cfgNow := a.getConfig()
		if !cfgNow.ProxyEnabled || cfgNow.ManualBypass {
			// 当前处于关闭接管或临时直连状态：重新开启接管并走完整热加载流程（含冲突检查与快照）
			next := cloneConfig(cfgNow)
			next.ManualBypass = false
			if findNginxBinary() != "" && len(next.Sites) > 0 {
				next.ProxyEnabled = true
				next.NginxManaged = true
			}
			res, err := a.applyNewConfigWithRollout(next, "手动同步端口并恢复接管")
			if err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			res["msg"] = "已重新开启 KWAF 接管并完成端口同步"
			jsonResponse(w, 200, res)
			return
		}
		res, err := a.nginx.Reconcile(cfgNow)
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res["ok"] = true
		res["manual_bypass"] = false
		jsonResponse(w, 200, res)
		return

	case path == "/api/protection/bypass" && r.Method == "GET":
		jsonResponse(w, 200, getBypassStatus(a))
		return

	case path == "/api/protection/bypass" && r.Method == "POST":
		var req struct {
			Enable bool `json:"enable"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": `请求体需为 {"enable": true/false}`})
			return
		}
		res, err := a.setManualBypass(req.Enable)
		if err != nil && res == nil {
			jsonResponse(w, 500, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err != nil && res != nil {
			if _, hasErr := res["error"]; !hasErr {
				res["error"] = err.Error()
			}
			if ok, exists := res["ok"].(bool); !exists || ok {
				res["ok"] = false
			}
		}
		jsonResponse(w, 200, res)
		return

	case path == "/api/rules/precheck" && r.Method == "POST":
		var req struct {
			VirtualPatches   *[]VirtualPatch `json:"virtual_patches"`
			SkipPrecheckOnce bool            `json:"force"`
		}
		_ = readBodyJSON(r, &req)
		if req.SkipPrecheckOnce {
			rep := map[string]interface{}{"ok": true, "passed": true, "skipped": true, "message": "已请求强制跳过回放预检"}
			jsonResponse(w, 200, rep)
			return
		}
		hasPatch := req.VirtualPatches != nil
		var patches []VirtualPatch
		if hasPatch {
			patches = *req.VirtualPatches
		}
		rep := a.runRulesReplayPrecheck(patches, hasPatch)
		jsonResponse(w, 200, rep)
		return

	case path == "/api/rules/precheck/status" && r.Method == "GET":
		cfgNow := a.getConfig()
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "enabled": !cfgNow.Advanced.UpdatePrecheckDisabled,
			"max_fp_pct": cfgNow.Advanced.UpdatePrecheckMaxFP, "last_report": a.getLastPrecheck(),
		})
		return

	case path == "/api/spider/verify" && r.Method == "GET":
		ip := r.URL.Query().Get("ip")
		jsonResponse(w, 200, adminVerifySpider(ip))
		return

	case path == "/api/events" && r.Method == "GET":
		q := r.URL.Query()
		limit := atoiDefault(q.Get("limit"), 200)
		events := a.events.Query(limit, q.Get("ip"), q.Get("action"), q.Get("category"), q.Get("kw"))
		if events == nil {
			events = []SecurityEvent{}
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "events": events, "count": len(events)})
		return

	case path == "/api/bans" && r.Method == "GET":
		list := a.bans.List()
		for _, b := range list {
			b.Loc = a.geo.Lookup(b.IP).Label
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "bans": list})
		return

	case path == "/api/bans/add" && r.Method == "POST":
		var req struct {
			IP      string `json:"ip"`
			Seconds int    `json:"seconds"`
			Reason  string `json:"reason"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if net.ParseIP(strings.TrimSpace(req.IP)) == nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "请输入有效的单个 IPv4 或 IPv6 地址"})
			return
		}
		dur := req.Seconds
		if dur == 0 {
			dur = a.getConfig().BanDefaultSec
		}
		if dur < 0 {
			dur = 0
		}
		if dur > 86400*365 {
			dur = 86400 * 365
		}
		if req.Reason == "" {
			req.Reason = "管理员手动封禁"
		}
		a.addBan(req.IP, dur, req.Reason, "manual")
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "已加入封禁列表"})
		return

	case path == "/api/bans/remove" && r.Method == "POST":
		var req struct {
			IP string `json:"ip"`
		}
		_ = readBodyJSON(r, &req)
		ok := a.bans.Remove(req.IP)
		jsonResponse(w, 200, map[string]interface{}{"ok": ok, "msg": map[bool]string{true: "已解封", false: "该 IP 不在封禁列表中"}[ok]})
		return

	case path == "/api/bans/batch_add" && r.Method == "POST":
		a.handleBatchBanAdd(w, r)
		return

	case path == "/api/bans/batch_remove" && r.Method == "POST":
		a.handleBatchUnban(w, r)
		return

	case path == "/api/bans/clear" && r.Method == "POST":
		a.handleClearBans(w, r)
		return

	case path == "/api/rules/simulate" && r.Method == "POST":
		a.handleSimulate(w, r)
		return

	case path == "/api/rules" && r.Method == "GET":
		cfg := a.getConfig()
		crsVer, ruleFiles, _ := a.engine.Box().info()
		files := []string{}
		for _, f := range listConfFiles(CustomRulesDir) {
			files = append(files, f)
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok":              true,
			"crs_version":     crsVer,
			"crs_files":       ruleFiles,
			"virtual_patches": cfg.VirtualPatches,
			"custom_files":    files,
		})
		return

	case path == "/api/rules/test" && r.Method == "POST":
		var req struct {
			Rule   string `json:"rule"`
			Action string `json:"action"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := validateVirtualPatchRule(req.Rule); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		cand := &VirtualPatch{Rule: req.Rule, Action: req.Action, Enabled: true}
		if cand.Action != "log" {
			cand.Action = "block"
		}
		_, err := a.engine.CompileOnly(a.getConfig(), cand)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "规则语法编译通过，可用于当前引擎"})
		return

	case path == "/api/rules/save" && r.Method == "POST":
		rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		var req VirtualPatch
		if err := json.Unmarshal(rawBody, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Rule) == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "规则名称和 SecLang 规则内容不能为空"})
			return
		}
		if err := validateVirtualPatchRule(req.Rule); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if req.Action != "log" {
			req.Action = "block"
		}
		if req.Severity == "" {
			req.Severity = "high"
		}
		next := cloneConfig(a.getConfig())
		if req.ID == 0 {
			var maxID int64 = 1
			for _, p := range next.VirtualPatches {
				if p.ID >= maxID {
					maxID = p.ID + 1
				}
			}
			req.ID = maxID
		}
		found := false
		for i := range next.VirtualPatches {
			if next.VirtualPatches[i].ID == req.ID {
				next.VirtualPatches[i] = req
				found = true
				break
			}
		}
		if !found {
			next.VirtualPatches = append(next.VirtualPatches, req)
		}
		var aux struct {
			SkipPrecheckOnce bool `json:"skip_precheck_once"`
		}
		_ = json.Unmarshal(rawBody, &aux)
		next.SkipPrecheckOnce = aux.SkipPrecheckOnce || r.URL.Query().Get("force") == "1"
		if _, err := a.applyNewConfig(next); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "id": req.ID, "msg": "虚拟补丁规则已保存并热生效"})
		return

	case path == "/api/rules/delete" && r.Method == "POST":
		var req struct {
			ID int64 `json:"id"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		next := cloneConfig(a.getConfig())
		out := next.VirtualPatches[:0]
		for _, p := range next.VirtualPatches {
			if p.ID != req.ID {
				out = append(out, p)
			}
		}
		next.VirtualPatches = out
		if _, err := a.applyNewConfig(next); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "已删除并热生效"})
		return

	case path == "/api/conflicts/summary" && r.Method == "GET":
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "summary": a.getConflicts().copySummary()})
		return

	case path == "/api/conflicts/scan" && (r.Method == "GET" || r.Method == "POST"):
		deep := r.URL.Query().Get("deep") == "1" || r.URL.Query().Get("deep") == "true"
		if r.Method == "POST" && r.Body != nil {
			var req struct {
				Deep bool `json:"deep"`
			}
			_ = readBodyJSON(r, &req)
			if req.Deep {
				deep = true
			}
		}
		jsonResponse(w, 200, a.getConflicts().Scan(deep))
		return

	case path == "/api/conflicts/quarantine" && r.Method == "POST":
		var req struct {
			Target       string `json:"target"`
			Confirm      string `json:"confirm"`
			IncludeTotal bool   `json:"include_total"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if req.Target != "" && req.Target != ConflictTargetBTWAF {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "实验性隔离目前仅支持目标 btwaf（宝塔官方 WAF）"})
			return
		}
		res := a.getConflicts().QuarantineBTWAF(req.Confirm, req.IncludeTotal)
		code := 200
		if !res.OK {
			code = 400
		}
		jsonResponse(w, code, res)
		return

	case path == "/api/conflicts/restore" && r.Method == "POST":
		var req struct {
			Confirm string `json:"confirm"`
			Reason  string `json:"reason"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res := a.getConflicts().RestoreBTWAF(req.Confirm, req.Reason)
		code := 200
		if !res.OK {
			code = 400
		}
		jsonResponse(w, code, res)
		return
	}

	// v0.6.0 高级安全与商业模块管理路由
	if strings.HasPrefix(path, "/api/rollout/") {
		a.handleRolloutAdmin(w, r)
		return
	}
	if strings.HasPrefix(path, "/api/patch_factory/") {
		a.handlePatchFactoryAdmin(w, r)
		return
	}
	if a.handleV264Admin(w, r) {
		return
	}
	if a.handleMasterAdmin(w, r) {
		return
	}
	if strings.HasPrefix(path, "/api/cluster/") {
		a.handleClusterAdmin(w, r)
		return
	}
	if strings.HasPrefix(path, "/api/license") || strings.HasPrefix(path, "/api/packs/") {
		a.handleLicensePackAdmin(w, r)
		return
	}
	if path == "/api/ssl/precheck" && r.Method == "GET" {
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "precheck": a.sslPrecheck()})
		return
	}
	if path == "/api/param_profile/status" && r.Method == "GET" {
		st := a.getAdv().prof.StatsSummary(a.getConfig().Advanced.ParamProfileMinSamples)
		st["config"] = map[string]interface{}{
			"enabled": a.getConfig().Advanced.ParamProfileEnabled,
			"block":   a.getConfig().Advanced.ParamProfileBlock,
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "profile": st})
		return
	}
	if path == "/api/param_profile/reset" && r.Method == "POST" {
		a.getAdv().prof.Reset()
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "参数画像已清空重学"})
		return
	}
	if path == "/api/cf/status" && r.Method == "GET" {
		st := a.getAdv().cfip.Status()
		st["cf_only_edge"] = a.getConfig().Advanced.CFOnlyEdge
		st["cf_auto_sync"] = a.getConfig().Advanced.CFAutoSync
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "cf": st})
		return
	}
	if path == "/api/cf/sync" && r.Method == "POST" {
		err := a.getAdv().cfip.Sync()
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "Cloudflare 官方 IP 段同步成功", "cf": a.getAdv().cfip.Status()})
		return
	}
	if path == "/api/fingerprints" && r.Method == "GET" {
		q := r.URL.Query().Get("ip")
		if strings.TrimSpace(q) == "" {
			items := a.getAdv().fps.Recent(50)
			if items == nil {
				items = []*clientTLSFP{}
			}
			jsonResponse(w, 200, map[string]interface{}{"ok": true, "items": items})
			return
		}
		fp := a.getAdv().fps.Query(q)
		if fp == nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "未找到该来源 IP 的指纹记录（请先通过 HTTPS 访问一次站点，或确认记录未超过 10 分钟过期）"})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "fingerprint": fp})
		return
	}

	jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "接口不存在: " + path})
}

func (a *App) serverLoc(cfg *Config) map[string]interface{} {
	return map[string]interface{}{
		"label": cfg.ServerLabel,
		"lat":   cfg.ServerLat,
		"lon":   cfg.ServerLon,
	}
}

func modeText(m string) string {
	switch m {
	case "block":
		return "拦截模式"
	case "observe":
		return "观察模式"
	default:
		return "已关闭"
	}
}
