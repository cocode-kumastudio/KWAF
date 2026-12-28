package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// walkHTTPLevelDirectives 遍历非 server/location 块内的顶层（http / main）指令，回调指令名、完整语句与所在行。
func walkHTTPLevelDirectives(lines []string, cb func(directive, fullStmt string)) {
	type blockFrame struct {
		kind string
	}
	stack := []blockFrame{}
	var buf strings.Builder

	flushDirective := func() {
		s := strings.TrimSpace(buf.String())
		buf.Reset()
		if s == "" {
			return
		}
		fields := strings.Fields(s)
		if len(fields) == 0 {
			return
		}
		inServerOrLoc := false
		for _, fr := range stack {
			if fr.kind == "server" || fr.kind == "location" {
				inServerOrLoc = true
				break
			}
		}
		if !inServerOrLoc {
			cb(strings.ToLower(fields[0]), s)
		}
	}

	for _, raw := range lines {
		code := stripNginxComment(raw) + "\n"
		var quote byte
		esc := false
		for i := 0; i < len(code); i++ {
			c := code[i]
			if quote != 0 {
				buf.WriteByte(c)
				if esc {
					esc = false
					continue
				}
				if c == '\\' {
					esc = true
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '\'', '"':
				quote = c
				buf.WriteByte(c)
			case '{':
				s := strings.TrimSpace(buf.String())
				buf.Reset()
				kind := ""
				if s != "" {
					// 形如 "server { ..." 或 "server" 的首词
					fields := strings.Fields(s)
					if len(fields) > 0 {
						kind = strings.ToLower(fields[len(fields)-1])
						if kind == "server" || kind == "location" || kind == "http" || kind == "upstream" || kind == "stream" || kind == "map" || kind == "if" {
							// ok
						} else {
							kind = strings.ToLower(fields[0])
						}
					}
				}
				stack = append(stack, blockFrame{kind: kind})
			case '}':
				// 关闭块前，若 } 前还有未加分号语句则先丢弃残留缓冲
				buf.Reset()
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case ';':
				flushDirective()
			default:
				buf.WriteByte(c)
			}
		}
	}
}

func scanExtraWAFs(g *nginxGraph, add func(ConflictItem), pass func(string, string), cm *ConflictManager) {
	type rule struct {
		id      string
		name    string
		summary string
		detail  string
		manual  string
		pred    func(stmt, lowFile string) bool
	}
	rules := []rule{
		{
			id: "modsecurity_nginx", name: "ModSecurity 模块/规则指令",
			summary: "Nginx 活动配置中启用了 ModSecurity 或加载了 ModSecurity 规则",
			detail:  "ModSecurity 与 KWAF（Coraza + CRS）同时开启会形成两套 Web 攻击检测链：拦截页/状态码不一致、攻击日志分散在两处、请求体被重复扫描增加延迟，且自定义规则可能与 CRS 互相干扰。",
			manual:  "# 方式一：在对应 Nginx 配置文件中把 ModSecurity 指令改为关闭或注释（保留配置方便恢复）：\n#   modsecurity off;\n#   #modsecurity_rules_file ...\n# 修改后务必执行：\n/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload\n# 若使用宝塔 Nginx 模块管理界面启用了 modsecurity，请在面板对应位置关闭并确认 nginx -t 通过。",
			pred: func(stmt, lowFile string) bool {
				l := strings.ToLower(stmt)
				if strings.Contains(l, "load_module") && strings.Contains(l, "modsecurity") {
					return true
				}
				if strings.HasPrefix(l, "modsecurity_rules") || strings.HasPrefix(l, "modsecurity_inclusion") {
					return true
				}
				if regexp.MustCompile(`(?i)^modsecurity\s+(on|yes)\s*;?$`).MatchString(l) {
					return true
				}
				return false
			},
		},
		{
			id: "naxsi_waf", name: "NAXSI WAF 指令",
			summary: "检测到 NAXSI 的 SecRulesEnabled / CheckRule 等指令",
			detail:  "NAXSI 会按自身评分规则阻断请求，与 KWAF 并存时会产生双重拦截判定。",
			manual:  "# 在命中的配置文件中注释 SecRulesEnabled / CheckRule / LearningMode 相关行（或设为 LearningMode 观察），然后执行：\n/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload",
			pred: func(stmt, lowFile string) bool {
				l := strings.ToLower(stmt)
				return strings.HasPrefix(l, "secrulesenabled") || strings.HasPrefix(l, "checkrule") || strings.HasPrefix(l, "learningmode")
			},
		},
		{
			id: "other_lua_waf", name: "其他第三方 Lua WAF",
			summary: "检测到非 btwaf 的 Lua WAF 路径或钩子（如 ngx_lua_waf / OpenWAF / 免费 WAF 等）",
			detail:  "非官方付费 btwaf 的第三方 Lua WAF 也会占用 access/rewrite/header_filter 等 Lua 执行阶段或设置全局 lua_package_path，可能与 KWAF 回源链叠加。",
			manual:  "# 1. 根据下方证据路径找到对应 WAF 配置文件并备份（例如 mv 到 /root/other_waf_backup/）\n# 2. 若钩子直接写在站点 conf 或 nginx.conf 内，只注释该 WAF 的 *_by_lua* / init_by_lua* 行，不要动 server_name/listen。\n# 3. 校验并重载：\n/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload",
			pred: func(stmt, lowFile string) bool {
				l := strings.ToLower(stmt)
				if isBTWAFStatement(stmt, false) {
					return false
				}
				if strings.HasPrefix(l, "lua_shared_dict ") && (strings.Contains(l, "waf") || strings.Contains(l, "twaf")) {
					return true
				}
				if strings.Contains(l, "free_waf") || strings.Contains(l, "ngx_lua_waf") || strings.Contains(l, "openwaf") || strings.Contains(l, "luawaf") {
					return true
				}
				if strings.Contains(l, "_by_lua") && (strings.Contains(l, "/waf/") || strings.Contains(l, "waf.lua") || strings.Contains(l, "init_waf")) {
					return true
				}
				return false
			},
		},
	}

	triggered := map[string]bool{}
	for _, f := range g.files {
		lines, err := readTextLines(f)
		if err != nil {
			continue
		}
		lowFile := strings.ToLower(filepath.Base(f))
		for _, r := range rules {
			cnt, sample := countMatchingStatements(lines, func(s string) bool { return r.pred(s, lowFile) })
			if cnt == 0 {
				continue
			}
			triggered[r.id] = true
			ev := []string{}
			for _, s := range sample {
				ev = append(ev, cm.disp(f)+"（"+s+"）")
			}
			add(ConflictItem{
				ID: r.id, Name: r.name, Category: "waf", Severity: "warning", Active: true,
				Summary: r.summary, Detail: r.detail, Evidence: ev, ManualAction: r.manual,
			})
		}
	}
	for _, r := range rules {
		if !triggered[r.id] {
			pass(r.id, r.name+"检查")
		}
	}
}

func (cm *ConflictManager) currentConfig() *Config {
	if cm.cfgGetter != nil {
		if c := cm.cfgGetter(); c != nil {
			return c
		}
	}
	return DefaultConfig()
}

func scanDirectiveRisks(cm *ConflictManager, g *nginxGraph, res *ConflictScanResult, add func(ConflictItem), pass func(string, string)) {
	luaPathLocs := []string{}
	realIPLocs := []string{}
	realIPVals := map[string]bool{}

	for _, f := range g.files {
		lines, err := readTextLines(f)
		if err != nil {
			continue
		}
		dp := cm.disp(f)
		walkHTTPLevelDirectives(lines, func(directive, fullStmt string) {
			switch directive {
			case "lua_package_path":
				luaPathLocs = append(luaPathLocs, dp+": "+fullStmt)
			case "real_ip_header":
				realIPLocs = append(realIPLocs, dp+": "+fullStmt)
				rest := strings.TrimSpace(strings.TrimSuffix(fullStmt, ";"))
				rest = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(rest), "real_ip_header"))
				realIPVals[rest] = true
			}
		})
	}

	if len(luaPathLocs) > 1 {
		add(ConflictItem{
			ID: "lua_package_path_multi", Name: "lua_package_path 多处定义", Category: "nginx", Severity: "warning", Active: true,
			Summary:  fmt.Sprintf("http 层级检测到 %d 处 lua_package_path 定义，可能导致 Nginx 重载失败", len(luaPathLocs)),
			Detail:   "nginx_lua 模块的 lua_package_path 在同一配置层级只允许定义一次。官方 WAF 升级或手动追加 Lua 库路径后常与现有路径重复，触发 \"directive is duplicate\"。KWAF 自身的 Coraza 引擎运行在 Go 进程内，不依赖 Nginx 的 lua_package_path。",
			Evidence: luaPathLocs, ManualAction: "# 只保留一处 lua_package_path，把多个搜索路径用分号 ; 合并到同一个字符串内（例如 \"path1/?.lua;path2/?.lua;;\"），然后执行 nginx -t。",
		})
	} else {
		pass("lua_package_path_multi", "lua_package_path 重复定义检查")
	}

	if len(realIPLocs) > 1 {
		vals := []string{}
		for v := range realIPVals {
			vals = append(vals, v)
		}
		sort.Strings(vals)
		add(ConflictItem{
			ID: "real_ip_header_multi", Name: "real_ip_header 多层/多处冲突", Category: "nginx", Severity: "warning", Active: true,
			Summary:      fmt.Sprintf("http 层级存在 %d 处 real_ip_header 指令（取值头：%s）", len(realIPLocs), strings.Join(vals, ", ")),
			Detail:       "KWAF 会在回源请求中携带 X-Forwarded-For 并生成 00-kwaf-realip.conf（real_ip_header X-Forwarded-For）。如果其他配置（如 CDN 插件生成的 real_ip 配置）也在 http 层级定义 real_ip_header，Nginx 会报 duplicate 错误，或导致真实客户端 IP 识别错乱、封禁误伤共享出口。",
			Evidence:     realIPLocs,
			ManualAction: "# 保留一个 http 层级的 real_ip_header（使用 KWAF 时为 real_ip_header X-Forwarded-For;），\n# 把各 CDN 的 set_real_ip_from 网段合并到同一个文件中，删除或注释多余的 real_ip_header 行后执行 nginx -t。",
		})
	} else {
		pass("real_ip_header_multi", "real_ip_header 冲突检查")
	}

	// 端口接管漂移 / 残留内部监听检查
	cfg := cm.currentConfig()
	vhostDir := cm.p("/www/server/panel/vhost/nginx")
	files, _ := filepath.Glob(filepath.Join(vhostDir, "*.conf"))
	sort.Strings(files)
	remainingPublic := []string{}
	orphanInternal := []string{}
	for _, f := range files {
		bn := filepath.Base(f)
		if strings.HasPrefix(bn, "00-kwaf") || strings.HasPrefix(bn, "kwaf_") || strings.Contains(strings.ToLower(bn), "btwaf") {
			continue
		}
		lines, err := readTextLines(f)
		if err != nil {
			continue
		}
		for _, raw := range lines {
			code := strings.TrimSpace(stripNginxComment(raw))
			if !strings.HasPrefix(strings.ToLower(code), "listen ") || !strings.HasSuffix(code, ";") {
				continue
			}
			arg := strings.TrimSpace(code[len("listen"):])
			arg = strings.TrimSpace(strings.TrimSuffix(arg, ";"))
			port, _, ok := parseListenPort(arg)
			if !ok {
				continue
			}
			first := strings.Trim(strings.Fields(arg)[0], `'"`)
			lowFirst := strings.ToLower(first)
			isInternalLoopback := strings.HasPrefix(lowFirst, "127.0.0.1:") || strings.HasPrefix(lowFirst, "[::1]:") || strings.HasPrefix(lowFirst, "localhost:")
			if port == 80 || (port == 443 && !strings.Contains(lowFirst, "127.0.0.1")) {
				if !strings.HasPrefix(lowFirst, "127.0.0.1:") || port == 80 {
					remainingPublic = append(remainingPublic, cm.disp(f)+" -> listen "+arg)
				}
			}
			if isInternalLoopback && (port == cfg.UpstreamHTTPPort || port == cfg.UpstreamHTTPSPort) {
				orphanInternal = append(orphanInternal, cm.disp(f)+" -> listen "+arg)
			}
		}
	}

	if cfg.ProxyEnabled && cfg.NginxManaged && len(remainingPublic) > 0 {
		add(ConflictItem{
			ID: "nginx_listen_drift", Name: "站点 vhost 端口接管状态漂移", Category: "nginx", Severity: "warning", Active: true,
			Summary:      "KWAF 显示已接管流量，但部分站点 vhost 仍直接监听公网 80/443",
			Detail:       "站点文件被宝塔重新保存、新增站点或手工还原后，listen 可能被改回 80/443，导致部分流量绕过 KWAF 或端口冲突。",
			Evidence:     limitStrings(remainingPublic, 8),
			ManualAction: "# 先在面板点击「同步端口/重新接管」或执行：\nkwaf reconcile\n# 若提示被官方 WAF 阻断，请先处理上方阻断项。",
		})
	} else {
		pass("nginx_listen_drift", "站点 vhost 接管一致性检查")
	}

	if !cfg.ProxyEnabled && len(orphanInternal) > 0 {
		add(ConflictItem{
			ID: "orphan_internal_listen", Name: "残留 KWAF 内部监听端口", Category: "nginx", Severity: "warning", Active: true,
			Summary:      "KWAF 当前未开启流量接管，但部分 vhost 仍监听 127.0.0.1 内部回源端口",
			Detail:       "这通常发生在异常断电、强制结束进程或手工改动配置之后。如果 KWAF 代理未监听这些请求，网站会出现连接失败。",
			Evidence:     limitStrings(orphanInternal, 8),
			ManualAction: "# 执行安全恢复（从备份还原原始 listen 并平滑 reload）：\nkwaf emergency\n# 或直接调用恢复接口后再确认站点可访问。",
		})
	} else {
		pass("orphan_internal_listen", "残留内部回源端口检查")
	}
	_ = res
}

func limitStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string{}, in[:n]...), fmt.Sprintf("... 另有 %d 条未展开", len(in)-n))
}

func (cm *ConflictManager) scanBTWAFFilesystemRuntime(add func(ConflictItem), pass func(string, string)) {
	cm.collectBTWAFRuntime(add, pass, false)
}

func (cm *ConflictManager) scanBTWAFRuntime(add func(ConflictItem), pass func(string, string), _ ...bool) {
	cm.collectBTWAFRuntime(add, pass, true)
}

func (cm *ConflictManager) collectBTWAFRuntime(add func(ConflictItem), pass func(string, string), deep bool) {
	cronHits := []string{}
	cronPaths := []string{"/var/spool/cron/root", "/var/spool/cron/crontabs/root"}
	for _, cp := range cronPaths {
		if b, err := os.ReadFile(cm.p(cp)); err == nil {
			for i, raw := range strings.Split(string(b), "\n") {
				t := strings.TrimSpace(raw)
				if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "SHELL=") || strings.HasPrefix(t, "PATH=") {
					continue
				}
				low := strings.ToLower(t)
				if strings.Contains(low, "/www/server/btwaf") || strings.Contains(low, "btwaf_") || strings.Contains(low, "plugin/btwaf") {
					cronHits = append(cronHits, cp+" 第"+strconv.Itoa(i+1)+"行: "+t)
				}
			}
		}
	}
	if dEntries, err := os.ReadDir(cm.p("/etc/cron.d")); err == nil {
		for _, de := range dEntries {
			if de.IsDir() {
				continue
			}
			p := cm.p("/etc/cron.d") + string(os.PathSeparator) + de.Name()
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			for _, raw := range strings.Split(string(b), "\n") {
				t := strings.TrimSpace(raw)
				low := strings.ToLower(t)
				if t != "" && !strings.HasPrefix(t, "#") && (strings.Contains(low, "/www/server/btwaf") || strings.Contains(low, "btwaf_")) {
					cronHits = append(cronHits, "/etc/cron.d/"+de.Name()+": "+t)
				}
			}
		}
	}

	unitHits := []string{}
	unitNames := map[string]bool{}
	for _, dirRel := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		dir := cm.p(dirRel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			name := de.Name()
			if de.IsDir() || (!strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".timer")) {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			low := strings.ToLower(string(b))
			if strings.Contains(low, "/www/server/btwaf") || strings.Contains(low, "plugin/btwaf") || strings.Contains(strings.ToLower(name), "btwaf") {
				if strings.Contains(strings.ToLower(name), "kwaf") {
					continue
				}
				unitNames[name] = true
				unitHits = append(unitHits, dirRel+"/"+name)
			}
		}
	}

	activeEvidence := []string{}
	if deep && cm.root == "" {
		names := make([]string, 0, len(unitNames))
		for n := range unitNames {
			names = append(names, n)
		}
		sort.Strings(names)
		if len(names) > 6 {
			names = names[:6]
		}
		for _, n := range names {
			out, err := cm.execOut(4, "systemctl", "is-active", n)
			if err == nil && strings.TrimSpace(out) == "active" {
				activeEvidence = append(activeEvidence, "systemd 单元 "+n+" 当前 active")
			}
		}
		// 扫描 /proc 命令行中引用 btwaf 目录的独立守护进程
		if pids, err := filepath.Glob("/proc/[0-9]*/cmdline"); err == nil {
			self := strconv.Itoa(os.Getpid())
			for _, cp := range pids {
				pid := filepath.Base(filepath.Dir(cp))
				if pid == self {
					continue
				}
				b, err := os.ReadFile(cp)
				if err != nil || len(b) == 0 {
					continue
				}
				cmd := strings.ReplaceAll(string(b), "\x00", " ")
				low := strings.ToLower(cmd)
				if strings.Contains(low, "nginx") || strings.Contains(low, "kwafd") {
					continue
				}
				if strings.Contains(low, "/www/server/btwaf") {
					if len(cmd) > 160 {
						cmd = cmd[:160]
					}
					activeEvidence = append(activeEvidence, "运行中进程 PID "+pid+": "+strings.TrimSpace(cmd))
					if len(activeEvidence) >= 12 {
						break
					}
				}
			}
		}
	}

	if len(cronHits) == 0 && len(unitHits) == 0 && len(activeEvidence) == 0 {
		pass("btwaf_background_tasks", "官方 WAF 关联定时任务 / 后台服务检查")
		return
	}
	ev := append([]string{}, limitStrings(cronHits, 6)...)
	ev = append(ev, limitStrings(unitHits, 6)...)
	ev = append(ev, limitStrings(activeEvidence, 6)...)
	sev := "info"
	if len(cronHits) > 0 || len(activeEvidence) > 0 {
		sev = "warning"
	}
	manual := "# 查看并处理仍在运行的官方 WAF 定时任务/后台服务（不影响 KWAF 文件）：\ncrontab -l | grep -i btwaf\nsystemctl list-unit-files | grep -i btwaf\n# 对确认不再需要的条目：用 crontab -e 注释对应行，或 systemctl stop <服务名> && systemctl disable <服务名>。\n# 注意：KWAF 实验性隔离只处理 Nginx 钩子，不自动修改 crontab 或禁用 systemd 单元，避免误停业务计划任务。"
	add(ConflictItem{
		ID: "btwaf_background_tasks", Name: "官方 WAF 关联定时任务/后台单元", Category: "system", Severity: sev, Active: true,
		Summary:  fmt.Sprintf("发现 %d 处定时任务/配置引用，%d 项活动服务或进程证据", len(cronHits), len(activeEvidence)),
		Detail:   "部分官方 WAF 版本带有智能 CC 封禁、日志上报或自动防护计划任务，个别任务可能执行 iptables 封禁或重载 Nginx。KWAF 不会自动改动 crontab，建议人工核对。",
		Evidence: ev, ManualAction: manual,
	})
}

func (cm *ConflictManager) scanSELinux(add func(ConflictItem), pass func(string, string)) {
	b, err := os.ReadFile(cm.p("/sys/fs/selinux/enforce"))
	if err != nil {
		pass("selinux_enforcing", "SELinux 状态检查")
		return
	}
	if strings.TrimSpace(string(b)) != "1" {
		pass("selinux_enforcing", "SELinux 状态检查")
		return
	}
	cfg := cm.currentConfig()
	add(ConflictItem{
		ID: "selinux_enforcing", Name: "SELinux Enforcing 模式", Category: "system", Severity: "warning", Active: true,
		Summary:      "SELinux 处于 Enforcing 状态，可能拦截 Nginx 回源连接内部端口",
		Detail:       fmt.Sprintf("SELinux 下 Nginx 反代回源需要 httpd_can_network_connect 权限；若自定义了非标准回源端口（当前 HTTP 回源 %d、HTTPS 回源 %d），还可能遇到端口类型限制，表现为网站 502 Bad Gateway。", cfg.UpstreamHTTPPort, cfg.UpstreamHTTPSPort),
		ManualAction: fmt.Sprintf("# 推荐精准放行 Nginx 发起网络连接（无需全局关闭 SELinux）：\nsetsebool -P httpd_can_network_connect 1\n# 若自定义回源端口被 SELinux 拒绝绑定，可将其加入 http_port_t（按需执行）：\nsemanage port -a -t http_port_t -p tcp %d 2>/dev/null || semanage port -m -t http_port_t -p tcp %d\n# 仍异常时可用 ausearch -m avc -ts recent 查看拒绝项。", cfg.UpstreamHTTPPort, cfg.UpstreamHTTPPort),
	})
}
