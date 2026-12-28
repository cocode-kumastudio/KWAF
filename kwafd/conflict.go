package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ConflictTargetBTWAF = "btwaf"
	ConfirmQuarantine   = "确认隔离"
	ConfirmRestore      = "确认恢复"
)

type ConflictItem struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"`
	Severity      string   `json:"severity"` // blocker / warning / info
	Active        bool     `json:"active"`
	Summary       string   `json:"summary"`
	Detail        string   `json:"detail"`
	Evidence      []string `json:"evidence,omitempty"`
	ManualAction  string   `json:"manual_action,omitempty"`
	CanQuarantine bool     `json:"can_quarantine"`
}

type BtwafState struct {
	Installed        bool   `json:"installed"`
	PluginDirExists  bool   `json:"plugin_dir_exists"`
	DataDirExists    bool   `json:"data_dir_exists"`
	HookFileExists   bool   `json:"hook_file_exists"`
	HooksActive      bool   `json:"hooks_active"`
	ConfigOpen       *bool  `json:"config_open"`
	Quarantined      bool   `json:"quarantined"`
	QuarantineID     string `json:"quarantine_id,omitempty"`
	QuarantineTime   int64  `json:"quarantine_time,omitempty"`
	ActiveHookCount  int    `json:"active_hook_count"`
	TotalStatsActive bool   `json:"total_stats_active"`
}

type ConflictSummary struct {
	ScannedAt        int64  `json:"scanned_at"`
	BlockerCount     int    `json:"blocker_count"`
	WarningCount     int    `json:"warning_count"`
	InfoCount        int    `json:"info_count"`
	BtwafInstalled   bool   `json:"btwaf_installed"`
	BtwafHooksActive bool   `json:"btwaf_hooks_active"`
	BtwafQuarantined bool   `json:"btwaf_quarantined"`
	NGINXTestOK      bool   `json:"nginx_test_ok"`
	NGINXTestKnown   bool   `json:"nginx_test_known"`
	TopMessage       string `json:"top_message"`
}

type ConflictScanResult struct {
	OK             bool                `json:"ok"`
	ScannedAt      int64               `json:"scanned_at"`
	DurationMS     int64               `json:"duration_ms"`
	Deep           bool                `json:"deep"`
	BlockerCount   int                 `json:"blocker_count"`
	WarningCount   int                 `json:"warning_count"`
	InfoCount      int                 `json:"info_count"`
	ChecksTotal    int                 `json:"checks_total"`
	Items          []ConflictItem      `json:"items"`
	Passed         []string            `json:"passed"`
	Btwaf          BtwafState          `json:"btwaf"`
	NGINXTestOK    bool                `json:"nginx_test_ok"`
	NGINXTestKnown bool                `json:"nginx_test_known"`
	Quarantine     *QuarantineManifest `json:"quarantine,omitempty"`
	ManualBTWAF    string              `json:"manual_btwaf"`
}

type commandRunner func(ctx context.Context, name string, args ...string) (string, error)

type ConflictManager struct {
	root      string
	nginxBin  string
	runCmd    commandRunner
	cfgGetter func() *Config

	sumMu      sync.Mutex
	sumCache   *ConflictSummary
	sumCacheAt time.Time
}

func defaultCommandRunner(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

func NewConflictManager() *ConflictManager {
	root := os.Getenv("KWAF_CONFLICT_ROOT")
	if root != "" {
		root = strings.TrimRight(filepath.Clean(root), string(os.PathSeparator))
		if root == "." || root == string(os.PathSeparator) {
			root = ""
		}
	}
	m := &ConflictManager{
		root:   root,
		runCmd: defaultCommandRunner,
	}
	m.nginxBin = os.Getenv("KWAF_NGINX_BIN")
	return m
}

var globalConflictManager = NewConflictManager()

func (a *App) getConflicts() *ConflictManager {
	a.conflictsOnce.Do(func() {
		if a.conflicts == nil {
			a.conflicts = NewConflictManager()
		}
		a.conflicts.cfgGetter = a.getConfig
	})
	return a.conflicts
}

// p 将 Linux 规范路径转换为当前环境实际路径（沙箱测试时带 root 前缀）。
func (cm *ConflictManager) p(linuxPath string) string {
	if cm.root == "" {
		return filepath.FromSlash(linuxPath)
	}
	return filepath.Join(cm.root, strings.TrimPrefix(filepath.FromSlash(linuxPath), string(os.PathSeparator)))
}

// disp 把内部路径还原为用户看到的服务器规范路径。
func (cm *ConflictManager) disp(path string) string {
	p := filepath.ToSlash(path)
	if cm.root != "" {
		r := filepath.ToSlash(cm.root)
		p = strings.TrimPrefix(p, strings.TrimSuffix(r, "/")+"/")
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
	}
	return p
}

func (cm *ConflictManager) execOut(timeoutSec int, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	if cm.runCmd != nil {
		return cm.runCmd(ctx, name, args...)
	}
	return defaultCommandRunner(ctx, name, args...)
}

func (cm *ConflictManager) nginxBinary() string {
	if cm.nginxBin != "" {
		return cm.nginxBin
	}
	if cm.root != "" {
		cand := cm.p("/www/server/nginx/sbin/nginx")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
		return ""
	}
	return findNginxBinary()
}

func stripNginxComment(line string) string {
	var quote byte
	esc := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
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
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

// splitNginxStatements 按分号切分指令语句（忽略引号与 {} 块内的分号），返回带分号的语句片段。
func splitNginxStatements(code string) []string {
	var out []string
	start := 0
	var quote byte
	esc := false
	depth := 0
	for i := 0; i < len(code); i++ {
		c := code[i]
		if quote != 0 {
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
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		case ';':
			if depth == 0 {
				seg := strings.TrimSpace(code[start : i+1])
				if seg != "" {
					out = append(out, seg)
				}
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(code[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

var reBTWAFSharedDict = regexp.MustCompile(`(?i)^lua_shared_dict\s+(btwaf\w*)\b`)

func isBTWAFStatement(stmt string, allowDropDict bool) bool {
	s := strings.TrimSpace(stmt)
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	if strings.Contains(low, "/www/server/btwaf") || strings.Contains(low, "/plugin/btwaf") || strings.Contains(low, "btwaf.conf") {
		return true
	}
	if reBTWAFSharedDict.MatchString(s) {
		return true
	}
	if allowDropDict && (strings.HasPrefix(low, "lua_shared_dict drop_ip ") || strings.HasPrefix(low, "lua_shared_dict drop_sum ")) {
		return true
	}
	if strings.HasPrefix(low, "include ") && strings.Contains(low, "btwaf") {
		return true
	}
	return false
}

func isTotalStatement(stmt string) bool {
	low := strings.ToLower(strings.TrimSpace(stmt))
	return strings.Contains(low, "/www/server/total/") || strings.Contains(low, "lua_shared_dict bt_total")
}

func isIncludeStatement(stmt string) bool {
	low := strings.ToLower(strings.TrimSpace(stmt))
	return strings.HasPrefix(low, "include ")
}

func parseIncludeArg(stmt string) string {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt), ";"))
	s = strings.TrimSpace(s[len("include"):])
	return stripQuotes(s)
}

func bracesBalanced(content string) bool {
	depth := 0
	for _, raw := range strings.Split(content, "\n") {
		code := stripNginxComment(raw)
		// 粗略排除引号内花括号（配置指令参数极少含花括号，逐行计算足够用于安全兜底）
		depth += strings.Count(code, "{") - strings.Count(code, "}")
		if depth < 0 {
			return false
		}
	}
	return depth == 0
}

type nginxGraph struct {
	mainPath         string
	files            []string // 排序去重后的活动配置文件（实际 FS 路径）
	viaGlob          map[string]bool
	explicitIncluded map[string][]string // 被精确路径 include 的文件 -> 引用方列表
}

func (cm *ConflictManager) mainNginxConf() string {
	cands := []string{
		cm.p("/www/server/nginx/conf/nginx.conf"),
		cm.p("/etc/nginx/nginx.conf"),
		cm.p("/usr/local/nginx/conf/nginx.conf"),
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

var reNginxInclude = regexp.MustCompile(`(?i)(?:^|[\s;{}])include\s+([^;]+);`)

func (cm *ConflictManager) buildNginxGraph() *nginxGraph {
	g := &nginxGraph{
		viaGlob:          map[string]bool{},
		explicitIncluded: map[string][]string{},
	}
	main := cm.mainNginxConf()
	if main == "" {
		return g
	}
	g.mainPath = main
	g.viaGlob[main] = true

	type queueItem struct {
		path string
		glob bool
	}
	queue := []queueItem{{path: main, glob: true}}
	visited := map[string]bool{}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		abs, err := filepath.Abs(cur.path)
		if err == nil {
			cur.path = abs
		}
		key := filepath.Clean(cur.path)
		if visited[key] {
			continue
		}
		visited[key] = true
		g.files = append(g.files, key)
		if cur.glob {
			g.viaGlob[key] = true
		}

		f, err := os.Open(key)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(f, 8*1024*1024))
		f.Close()
		var args []string
		for _, raw := range strings.Split(string(b), "\n") {
			code := stripNginxComment(raw)
			for _, m := range reNginxInclude.FindAllStringSubmatch(code, -1) {
				arg := stripQuotes(strings.TrimSpace(m[1]))
				if arg != "" {
					args = append(args, arg)
				}
			}
		}
		for _, arg := range args {
			patterns := []string{}
			if filepath.IsAbs(arg) {
				patterns = append(patterns, filepath.Clean(cm.p(filepath.FromSlash(arg))))
			} else {
				patterns = append(patterns, filepath.Join(filepath.Dir(main), filepath.FromSlash(arg)))
				p2 := filepath.Join(filepath.Dir(key), filepath.FromSlash(arg))
				if p2 != patterns[0] {
					patterns = append(patterns, p2)
				}
			}
			matchedAny := false
			for _, pat := range patterns {
				if strings.ContainsAny(pat, "*?[") {
					matches, _ := filepath.Glob(pat)
					sort.Strings(matches)
					for _, mp := range matches {
						st, err := os.Stat(mp)
						if err != nil || st.IsDir() {
							continue
						}
						matchedAny = true
						g.viaGlob[filepath.Clean(mp)] = true
						queue = append(queue, queueItem{path: mp, glob: true})
					}
				} else {
					st, err := os.Stat(pat)
					if err == nil && !st.IsDir() {
						matchedAny = true
						ck := filepath.Clean(pat)
						g.explicitIncluded[ck] = append(g.explicitIncluded[ck], key)
						queue = append(queue, queueItem{path: ck, glob: false})
					}
				}
				if matchedAny && !strings.HasPrefix(arg, ".") {
					break
				}
			}
		}
	}
	sort.Strings(g.files)
	return g
}

func countMatchingStatements(lines []string, pred func(string) bool) (int, []string) {
	cnt := 0
	var evidence []string
	for idx, raw := range lines {
		code := strings.TrimSpace(stripNginxComment(raw))
		if code == "" || strings.HasPrefix(code, "KWAF_QUARANTINE:") {
			continue
		}
		for _, st := range splitNginxStatements(code) {
			if pred(st) {
				cnt++
				if len(evidence) < 6 {
					compact := strings.TrimSpace(raw)
					if len(compact) > 180 {
						compact = compact[:180] + "..."
					}
					evidence = append(evidence, fmt.Sprintf("第 %d 行: %s", idx+1, compact))
				}
			}
		}
	}
	return cnt, evidence
}

func (cm *ConflictManager) readBtwafConfigOpen() *bool {
	b, err := os.ReadFile(cm.p("/www/server/btwaf/config.json"))
	if err != nil {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	if v, ok := m["open"].(bool); ok {
		return &v
	}
	return nil
}

// scanBTWAFHooks 扫描活动 Nginx 配置中仍生效的 btwaf 钩子。
func (cm *ConflictManager) scanBTWAFHooks(g *nginxGraph) (map[string][]string, map[string]int, int) {
	ev := map[string][]string{}
	counts := map[string]int{}
	totalCnt := 0
	if g == nil {
		g = cm.buildNginxGraph()
	}
	for _, path := range g.files {
		lines, err := readTextLines(path)
		if err != nil {
			continue
		}
		isBTConf := strings.Contains(strings.ToLower(filepath.Base(path)), "btwaf")
		cnt, sample := countMatchingStatements(lines, func(s string) bool {
			return isBTWAFStatement(s, isBTConf)
		})
		if cnt > 0 {
			dp := cm.disp(path)
			counts[dp] = cnt
			totalCnt += cnt
			for _, s := range sample {
				ev[dp] = append(ev[dp], s)
			}
		}
	}
	// 兼容未匹配通配但位于 vhost 目录下的 btwaf.conf（若被显式包含已包含在上面的图里）
	return ev, counts, totalCnt
}

func readTextLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	return strings.Split(string(b), "\n"), nil
}

// blockingTakeoverReasons 供 NginxManager.Reconcile 在改写端口前做快速纯文件阻断检查。
func (cm *ConflictManager) blockingTakeoverReasons() []string {
	g := cm.buildNginxGraph()
	_, counts, total := cm.scanBTWAFHooks(g)
	if total == 0 {
		return nil
	}
	files := make([]string, 0, len(counts))
	for f := range counts {
		files = append(files, f)
	}
	sort.Strings(files)
	if len(files) > 3 {
		files = append(files[:3], "...")
	}
	return []string{
		fmt.Sprintf("宝塔官方 WAF（btwaf）仍在 Nginx 活动配置中挂载了 %d 条钩子（涉及：%s）。为避免双 WAF 冲突，KWAF 已拒绝改写 80/443 端口；请先手动关闭官方 WAF 或在「全局设置 → 冲突检测」确认隔离（也可用 kwaf conflicts 处理）。", total, strings.Join(files, ", ")),
	}
}

func (cm *ConflictManager) Summary() *ConflictSummary {
	cm.sumMu.Lock()
	defer cm.sumMu.Unlock()
	if cm.sumCache != nil && time.Since(cm.sumCacheAt) < 4*time.Second {
		return cm.sumCache
	}
	s := cm.computeSummary()
	cm.sumCache = s
	cm.sumCacheAt = time.Now()
	return s
}

// copySummary 返回去掉缓存引用的副本，避免调用方修改缓存对象。
func (cm *ConflictManager) copySummary() *ConflictSummary {
	s := *cm.Summary()
	return &s
}

func (cm *ConflictManager) computeSummary() *ConflictSummary {
	g := cm.buildNginxGraph()
	b := cm.computeBtwafState(g, nil)
	s := &ConflictSummary{
		ScannedAt:        time.Now().Unix(),
		BtwafInstalled:   b.Installed,
		BtwafHooksActive: b.HooksActive,
		BtwafQuarantined: b.Quarantined,
	}
	res := cm.scanInternal(false, false, g)
	s.BlockerCount = res.BlockerCount
	s.WarningCount = res.WarningCount
	s.InfoCount = res.InfoCount
	if res.BlockerCount > 0 {
		s.TopMessage = fmt.Sprintf("检测到 %d 项高优先级冲突阻断项，处理前 KWAF 不会强行接管端口", res.BlockerCount)
	} else if b.Quarantined {
		s.TopMessage = "官方 WAF 钩子已隔离备份，可随时在冲突检测页恢复"
	} else if b.HooksActive {
		s.TopMessage = "官方 WAF 的 Nginx 钩子仍处于挂载状态"
	} else if b.Installed {
		s.TopMessage = "官方 WAF 目录存在但 Nginx 未挂载其钩子，不影响 KWAF 接管"
	} else {
		s.TopMessage = "未检测到阻断级环境冲突"
	}
	return s
}

func (cm *ConflictManager) computeBtwafState(g *nginxGraph, prevScanHooks map[string][]string) BtwafState {
	pluginDir := cm.p("/www/server/panel/plugin/btwaf")
	dataDir := cm.p("/www/server/btwaf")
	_, errP := os.Stat(pluginDir)
	_, errD := os.Stat(dataDir)
	pluginExists := errP == nil
	dataExists := errD == nil
	hookExists := false
	if _, err := os.Stat(cm.p("/www/server/panel/vhost/nginx/btwaf.conf")); err == nil {
		hookExists = true
	}
	ev, _, total := cm.scanBTWAFHooks(g)
	_ = prevScanHooks
	_ = ev
	b := BtwafState{
		Installed:       pluginExists || dataExists || hookExists,
		PluginDirExists: pluginExists,
		DataDirExists:   dataExists,
		HookFileExists:  hookExists,
		HooksActive:     total > 0,
		ConfigOpen:      cm.readBtwafConfigOpen(),
		ActiveHookCount: total,
	}
	if m := cm.loadActiveManifest(); m != nil {
		b.Quarantined = true
		b.QuarantineID = m.ID
		b.QuarantineTime = m.CreatedAt
	}
	// total 统计钩子状态
	for _, path := range g.files {
		if strings.EqualFold(filepath.Base(path), "total.conf") {
			if lines, err := readTextLines(path); err == nil {
				cnt, _ := countMatchingStatements(lines, isTotalStatement)
				if cnt > 0 {
					b.TotalStatsActive = true
				}
			}
		}
	}
	return b
}

func (cm *ConflictManager) Scan(deep bool) *ConflictScanResult {
	cm.sumMu.Lock()
	cm.sumCache = nil
	cm.sumMu.Unlock()
	return cm.scanInternal(deep, true, nil)
}

func (cm *ConflictManager) scanInternal(deep bool, computeState bool, preGraph *nginxGraph) *ConflictScanResult {
	_ = computeState
	start := time.Now()
	g := preGraph
	if g == nil {
		g = cm.buildNginxGraph()
	}
	b := cm.computeBtwafState(g, nil)
	res := &ConflictScanResult{
		OK:          true,
		ScannedAt:   time.Now().Unix(),
		Deep:        deep,
		Btwaf:       b,
		Passed:      []string{},
		Items:       []ConflictItem{},
		ManualBTWAF: manualBTWAFShell(),
	}
	if m := cm.loadActiveManifest(); m != nil {
		res.Quarantine = m
	}

	allChecks := []ConflictItem{}
	checkNames := map[string]string{}

	addCheck := func(item ConflictItem) {
		checkNames[item.ID] = item.Name
		allChecks = append(allChecks, item)
	}
	passCheck := func(id, name string) {
		checkNames[id] = name
		res.Passed = append(res.Passed, name)
	}

	// 1. 官方 WAF 目录存在性（纯目录存在不再误报为危险冲突）
	_ = checkNames
	if b.Installed {
		detail := "仅检测到宝塔官方 WAF 的插件目录或数据目录，Nginx 当前未挂载其过滤钩子，不会与 KWAF 冲突。"
		manual := "如确认不再使用官方 WAF，可在宝塔「软件商店 → 已安装」卸载 Nginx防火墙；卸载后若仍有残留目录且未被 Nginx 引用，可保留不管，无需删除 /www/server/btwaf 历史数据。"
		if b.ConfigOpen != nil {
			if *b.ConfigOpen {
				detail += " 注意：官方 config.json 中 open=true（业务开关开启，但 Nginx 钩子未挂载时不会执行请求过滤）。"
			} else {
				detail += " 官方 config.json 中 open=false（业务开关已关闭）。"
			}
		}
		sev := "info"
		if b.HooksActive {
			sev = "info"
			detail = "检测到官方 WAF 文件存在（具体挂载冲突见下方阻断项）。"
			manual = ""
		}
		addCheck(ConflictItem{
			ID: "btwaf_files", Name: "宝塔官方 WAF 目录/文件", Category: "waf", Severity: sev, Active: true,
			Summary: "官方 WAF 目录存在，Nginx 未挂载钩子（不冲突）", Detail: detail, ManualAction: manual,
		})
	} else {
		passCheck("btwaf_files", "宝塔官方 WAF 目录检查")
	}

	// 2. 官方 WAF Nginx 活动钩子（真正的阻断项）
	btwafEv, btwafCounts, btwafLines := cm.scanBTWAFHooks(g)
	if btwafLines > 0 {
		var evid []string
		keys := make([]string, 0, len(btwafCounts))
		for k := range btwafCounts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, e := range btwafEv[k] {
				if len(evid) < 10 {
					evid = append(evid, k+"（"+e+"）")
				}
			}
		}
		openTxt := "未知"
		if b.ConfigOpen != nil {
			openTxt = map[bool]string{true: "开启(open=true)", false: "关闭(open=false)"}[*b.ConfigOpen]
		}
		addCheck(ConflictItem{
			ID: "btwaf_nginx_hooks", Name: "宝塔官方 WAF Nginx 钩子挂载", Category: "waf", Severity: "blocker", Active: true,
			Summary:       fmt.Sprintf("Nginx 活动配置仍加载官方 WAF Lua 钩子（%d 个文件、%d 处；面板业务开关：%s）", len(btwafCounts), btwafLines, openTxt),
			Detail:        "官方 WAF 的开关只修改 /www/server/btwaf/config.json 的 open 字段，即便设为 false，只要 btwaf.conf 或相关 lua 指令仍在 Nginx 配置中，init/access/body 等 Lua 阶段、lua_shared_dict 与 lua_package_path 依旧会被加载，可能与 KWAF 或第三方 Lua 模块冲突。",
			Evidence:      evid,
			ManualAction:  manualBTWAFShell(),
			CanQuarantine: true,
		})
	} else if b.Quarantined {
		res.Passed = append(res.Passed, "宝塔官方 WAF Nginx 钩子（当前已隔离备份）")
	} else {
		passCheck("btwaf_nginx_hooks", "宝塔官方 WAF Nginx 钩子挂载检查")
	}

	// 3. 官方 WAF 钩子文件存在但未被活动 include 链加载（残留文件提示）
	orphanHooks := []string{}
	if bh, err := os.Stat(cm.p("/www/server/panel/vhost/nginx/btwaf.conf")); err == nil && !bh.IsDir() {
		found := false
		for _, f := range g.files {
			if strings.EqualFold(filepath.Base(f), "btwaf.conf") {
				found = true
				break
			}
		}
		if !found {
			orphanHooks = append(orphanHooks, "/www/server/panel/vhost/nginx/btwaf.conf")
		}
	}
	if len(orphanHooks) > 0 {
		addCheck(ConflictItem{
			ID: "btwaf_orphan_file", Name: "官方 WAF 未加载残留配置文件", Category: "waf", Severity: "info", Active: true,
			Summary:      "btwaf.conf 文件存在，但当前未被 Nginx 活动 include 链加载（不生效）",
			Detail:       "该文件不在当前 Nginx 配置树的包含范围内（例如主配置只包含特定站点文件），不会执行过滤。",
			Evidence:     orphanHooks,
			ManualAction: "# 如需归档留存（确认未被任何 include 引用）：\nmkdir -p /root/btwaf_manual_backup && mv /www/server/panel/vhost/nginx/btwaf.conf /root/btwaf_manual_backup/ 2>/dev/null\n/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload",
		})
	} else {
		passCheck("btwaf_orphan_file", "官方 WAF 残留未加载配置检查")
	}

	// 4. total 统计组件（官方 WAF 安装时捆绑的日志钩子，默认仅提示）
	if b.TotalStatsActive {
		addCheck(ConflictItem{
			ID: "bt_total_stats", Name: "宝塔 total 访问统计 Lua 钩子", Category: "waf", Severity: "info", Active: true,
			Summary:      "检测到 total.conf 中的 log_by_lua / 共享内存统计钩子（仅日志阶段，默认保留）",
			Detail:       "total 组件常用于网站监控报表，也会被部分官方 WAF 版本捆绑安装。它只在响应日志阶段统计，一般不与 KWAF 冲突；只有在 Nginx 报 lua_shared_dict 重复或希望一并停用的时候才需要处理。",
			ManualAction: "# 确认需要停用 total 统计时再执行（先备份）：\nmkdir -p /root/total_backup\n[ -f /www/server/panel/vhost/nginx/total.conf ] && mv /www/server/panel/vhost/nginx/total.conf /root/total_backup/\n/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload",
		})
	} else {
		passCheck("bt_total_stats", "宝塔 total 统计钩子冲突检查")
	}

	// 5. 其他类型 WAF：ModSecurity / NAXSI / 其他 Lua WAF / 宝塔免费 WAF
	scanExtraWAFs(g, addCheck, passCheck, cm)

	// 6. 通用 Nginx 配置指令风险：lua_package_path 重复、real_ip_header 冲突、端口残留漂移
	scanDirectiveRisks(cm, g, res, addCheck, passCheck)

	// 7. systemd / 进程 / crontab 中残留的 btwaf 活动组件（纯文件与轻量命令）
	if deep || cm.root == "" {
		cm.scanBTWAFRuntime(addCheck, passCheck)
	} else {
		cm.scanBTWAFFilesystemRuntime(addCheck, passCheck)
	}

	// 8. 深度检测：nginx -t、80/443 与内部回源端口占用、SELinux
	if deep {
		cm.scanNginxTest(addCheck, passCheck, &res.NGINXTestOK, &res.NGINXTestKnown)
		cm.scanPortConflicts(res, addCheck, passCheck)
		cm.scanSELinux(addCheck, passCheck)
	} else {
		passCheck("deep_checks", "深度检测项（端口占用 / nginx -t / SELinux，进入「深度扫描」时检查）")
		res.NGINXTestKnown = false
	}

	// 汇总活动项并按严重级别排序（非活动的 info 也保留 Active=true 便于展示目录残留提示）
	items := allChecks
	sort.SliceStable(items, func(i, j int) bool {
		return severityRank(items[i].Severity) < severityRank(items[j].Severity)
	})
	res.Items = items
	for _, it := range items {
		switch it.Severity {
		case "blocker":
			res.BlockerCount++
		case "warning":
			res.WarningCount++
		default:
			res.InfoCount++
		}
	}
	res.ChecksTotal = len(checkNames)
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func severityRank(s string) int {
	switch s {
	case "blocker":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

func manualBTWAFShell() string {
	return `# 1. 建备份目录并备份官方 WAF 钩子与主配置（备份放 /root，不放 /tmp 防重启丢失）
BK="/root/btwaf_manual_backup_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BK"
cp -a /www/server/nginx/conf/nginx.conf "$BK/nginx.conf" 2>/dev/null || true
cp -a /www/server/panel/vhost/nginx/btwaf.conf "$BK/" 2>/dev/null || true

# 2. 把官方 WAF 的 Nginx 挂载文件移出 *.conf 匹配范围（不删除 /www/server/btwaf 数据目录）
if [ -f /www/server/panel/vhost/nginx/btwaf.conf ]; then
  mv /www/server/panel/vhost/nginx/btwaf.conf "$BK/btwaf.conf"
fi

# 3. 检查是否还有未注释的 btwaf 引用（若 grep 有输出，编辑对应文件注释相关 include/lua 行）
grep -RInE '^[^#]*btwaf' /www/server/nginx/conf/nginx.conf /www/server/panel/vhost/nginx/*.conf 2>/dev/null || true

# 4. 语法校验通过后平滑重载 Nginx
/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload`
}

func (cm *ConflictManager) scanNginxTest(add func(ConflictItem), pass func(string, string), okPtr *bool, knownPtr *bool) {
	bin := cm.nginxBinary()
	if bin == "" {
		*knownPtr = true
		*okPtr = false
		add(ConflictItem{
			ID: "nginx_missing", Name: "Nginx 二进制检测", Category: "nginx", Severity: "blocker", Active: true,
			Summary:      "未找到 Nginx 可执行文件，无法进行配置校验与接管",
			Detail:       "已检查宝塔默认路径 /www/server/nginx/sbin/nginx、系统路径及 PATH。",
			ManualAction: "# 确认 Nginx 安装状态（宝塔面板 → 软件商店 → Nginx），安装完成后重试。",
		})
		return
	}
	out, err := cm.execOut(25, bin, "-t")
	*knownPtr = true
	if err == nil {
		*okPtr = true
		pass("nginx_test", "Nginx 当前配置语法校验（nginx -t）")
		return
	}
	*okPtr = false
	if len(out) > 600 {
		out = out[len(out)-600:]
	}
	detail := "Nginx 当前配置校验失败，KWAF 接管端口也会执行 nginx -t，损坏状态下会被自动回滚保护。"
	manual := "根据下方错误信息修复对应配置文件；若是 btwaf 的 Lua 指令报错（如 unknown directive \"lua_shared_dict\" 或 Lua 模块缺失），可先通过本页「隔离并备份官方 WAF」摘除其钩子（隔离后必须通过 nginx -t 才会保留变更）。"
	if strings.Contains(out, "lua_package_path") && strings.Contains(out, "duplicate") {
		detail += " 检测到典型问题：lua_package_path 被重复定义。"
		manual = "编辑重复的 lua_package_path 所在文件（常见于 nginx.conf 与 /www/server/panel/vhost/nginx/btwaf.conf），合并路径或隔离官方 WAF 钩子后执行 nginx -t 验证。"
	}
	if strings.Contains(out, "lua_shared_dict") && strings.Contains(out, "unknown directive") {
		detail += " 当前 Nginx 未编译 ngx_lua 模块，无法加载官方 WAF 的 Lua 配置。"
	}
	add(ConflictItem{
		ID: "nginx_test_failed", Name: "Nginx 配置语法校验", Category: "nginx", Severity: "blocker", Active: true,
		Summary: "nginx -t 未通过，需先修复现有 Nginx 配置", Detail: detail,
		Evidence: []string{strings.TrimSpace(out)}, ManualAction: manual,
	})
}

type listenerInfo struct {
	Addr      string
	Port      int
	Processes []string // name:pid
}

func (cm *ConflictManager) listListeners() []listenerInfo {
	out, err := cm.execOut(6, "ss", "-H", "-ltnp")
	if err != nil || strings.TrimSpace(out) == "" {
		out, err = cm.execOut(6, "netstat", "-ltnp")
	}
	if err != nil {
		return nil
	}
	var res []listenerInfo
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "LISTEN") && !strings.Contains(line, "\"") && !strings.HasPrefix(line, "tcp") {
			// ss -H 输出不一定以 LISTEN 开头（如 ss -H -ltnp 第二列），直接按列解析兜底
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		// ss: State Recv-Q Send-Q Local-Address:Port Peer-Address:Port Process
		// netstat: Proto Recv-Q Send-Q Local-Address Foreign-Address State PID/Program
		localField := ""
		procField := ""
		if strings.HasPrefix(strings.ToLower(fields[0]), "tcp") {
			if len(fields) < 7 || !strings.Contains(strings.ToUpper(line), "LISTEN") {
				continue
			}
			localField = fields[3]
			procField = fields[len(fields)-1]
		} else {
			if strings.ToUpper(fields[0]) != "LISTEN" {
				continue
			}
			localField = fields[3]
			if len(fields) >= 6 {
				procField = strings.Join(fields[5:], " ")
			}
		}
		host, portStr := splitHostPort(localField)
		port, _ := strconv.Atoi(portStr)
		if port <= 0 {
			continue
		}
		li := listenerInfo{Addr: strings.Trim(host, "[]"), Port: port}
		re := regexp.MustCompile(`\("([^"]+)"\s*,\s*pid=(\d+)`)
		for _, m := range re.FindAllStringSubmatch(procField, -1) {
			li.Processes = append(li.Processes, m[1]+":"+m[2])
		}
		if len(li.Processes) == 0 && strings.Contains(procField, "/") && procField != "-" {
			// netstat 格式 1234/nginx
			part := strings.SplitN(strings.Fields(procField)[0], "/", 2)
			if len(part) == 2 {
				li.Processes = append(li.Processes, part[1]+":"+part[0])
			}
		}
		res = append(res, li)
	}
	return res
}

func splitHostPort(s string) (string, string) {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "", ""
}

func listenerPortArg(listenAddr string, fallback int) int {
	_, ps := splitHostPort(listenAddr)
	p, _ := strconv.Atoi(ps)
	if p > 0 {
		return p
	}
	return fallback
}

func (cm *ConflictManager) processCmdline(pid string) string {
	if cm.root != "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
	if err != nil {
		return ""
	}
	s := strings.ReplaceAll(string(b), "\x00", " ")
	if len(s) > 240 {
		s = s[:240]
	}
	return strings.TrimSpace(s)
}

func (cm *ConflictManager) dockerPublishInfo() map[int][]string {
	res := map[int][]string{}
	if cm.root != "" {
		return res
	}
	out, err := cm.execOut(5, "docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}")
	if err != nil {
		return res
	}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		re := regexp.MustCompile(`:(\d+)->`)
		seen := map[int]bool{}
		for _, m := range re.FindAllStringSubmatch(parts[2], -1) {
			p, _ := strconv.Atoi(m[1])
			if p > 0 && !seen[p] {
				seen[p] = true
				res[p] = append(res[p], parts[0]+"（镜像 "+parts[1]+"）")
			}
		}
	}
	return res
}

func (cm *ConflictManager) scanPortConflicts(res *ConflictScanResult, add func(ConflictItem), pass func(string, string)) {
	cfg := DefaultConfig()
	if cm.cfgGetter != nil {
		cfg = cm.cfgGetter()
	}
	pubHTTP := listenerPortArg(cfg.HTTPListen, 80)
	pubHTTPS := listenerPortArg(cfg.HTTPSListen, 443)
	upHTTP := cfg.UpstreamHTTPPort
	if upHTTP <= 0 {
		upHTTP = 18080
	}
	upHTTPS := cfg.UpstreamHTTPSPort
	if upHTTPS <= 0 {
		upHTTPS = 18443
	}

	listeners := cm.listListeners()
	selfPID := strconv.Itoa(os.Getpid())
	dockerMap := cm.dockerPublishInfo()

	type portHit struct {
		port int
		desc []string
		hint string
	}
	pubHits := map[int]*portHit{}
	upHits := map[int]*portHit{}

	for _, l := range listeners {
		isPub := l.Port == pubHTTP || l.Port == pubHTTPS
		isUp := l.Port == upHTTP || l.Port == upHTTPS
		if !isPub && !isUp {
			continue
		}
		nonNginx := false
		var descs []string
		hintSet := map[string]bool{}
		var hints []string
		for _, np := range l.Processes {
			parts := strings.SplitN(np, ":", 2)
			name, pid := parts[0], ""
			if len(parts) == 2 {
				pid = parts[1]
			}
			if pid == selfPID || strings.Contains(strings.ToLower(name), "kwafd") {
				continue
			}
			low := strings.ToLower(name)
			if strings.Contains(low, "nginx") || strings.Contains(low, "tengine") || strings.Contains(low, "openresty") {
				continue // Nginx 持有 80/443 是接管前正常状态，内部回源端口由 Nginx 持有也正常
			}
			nonNginx = true
			cmd := cm.processCmdline(pid)
			label := name + "(pid " + pid + ")"
			if cmd != "" {
				label += " " + cmd
			}
			descs = append(descs, label)
			for _, d := range dockerMap[l.Port] {
				descs = append(descs, "Docker 映射: "+d)
				lowD := strings.ToLower(d)
				switch {
				case strings.Contains(lowD, "safeline") || strings.Contains(lowD, "chaitin"):
					hintSet["检测到雷池 SafeLine 容器映射该端口：需在雷池控制台/部署目录调整站点监听端口（或停用雷池对外端口映射）并重启其服务后再开启 KWAF 接管。"] = true
				case strings.Contains(lowD, "btwaf") || strings.Contains(lowD, "cloudwaf"):
					hintSet["检测到堡塔云 WAF 等反向代理容器映射该端口：需在云 WAF 控制台将业务端口迁出 80/443（或停止对应容器），避免反代链路互相覆盖。"] = true
				default:
					hintSet[fmt.Sprintf("端口由 Docker 容器映射占用，可执行 docker ps --filter publish=%d 找到对应容器后调整端口映射或停止容器。", l.Port)] = true
				}
			}
			switch {
			case strings.Contains(low, "safeline") || strings.Contains(low, "chaitin"):
				hintSet["进程属于雷池 SafeLine WAF，请先在雷池侧关闭占用 80/443 的反向代理站点，避免双反代叠加。"] = true
			case strings.Contains(low, "caddy"):
				hintSet["进程为 Caddy：若不再用 Caddy 对外提供 80/443 服务，可执行 systemctl stop caddy && systemctl disable caddy（先确认网站后端已由 Nginx 接管）。"] = true
			case strings.Contains(low, "httpd") || strings.Contains(low, "apache"):
				hintSet["端口被 Apache/httpd 占用：若宝塔站点使用 Nginx，请确认 Apache 仅监听其他端口或停止 Apache 服务。"] = true
			case strings.Contains(low, "haproxy"):
				hintSet["端口被 HAProxy 占用：请调整 HAProxy 前端监听端口或停用该监听段后再开启 KWAF。"] = true
			case strings.Contains(low, "traefik"):
				hintSet["端口被 Traefik 占用：请修改 Traefik 入口 entryPoints 端口，避免与 KWAF 公网监听重叠。"] = true
			}
		}
		if !nonNginx {
			continue
		}
		for h := range hintSet {
			hints = append(hints, h)
		}
		if len(hints) == 0 {
			hints = append(hints, fmt.Sprintf("请先确认该进程是否为业务必需：执行 ss -ltnp | grep ':%d ' 与 ps -fp <PID> 核实；若可迁移，修改其监听端口或用 systemctl/docker 停止后再开启 KWAF。", l.Port))
		}
		sort.Strings(hints)
		h := &portHit{port: l.Port, desc: descs, hint: strings.Join(hints, "\n")}
		if isUp {
			if upHits[l.Port] == nil {
				upHits[l.Port] = h
			}
		} else {
			if pubHits[l.Port] == nil {
				pubHits[l.Port] = h
			}
		}
	}

	if len(pubHits) > 0 {
		var ports []int
		var evid []string
		var mans []string
		for p, h := range pubHits {
			ports = append(ports, p)
			evid = append(evid, h.desc...)
			mans = append(mans, h.hint)
		}
		sort.Ints(ports)
		add(ConflictItem{
			ID: "public_port_occupied", Name: "公网 Web 端口被非 Nginx 进程占用", Category: "port", Severity: "blocker", Active: true,
			Summary:  fmt.Sprintf("端口 %v 正被非 Nginx 进程监听，KWAF 无法直接接管", ports),
			Detail:   "KWAF 反向代理需要监听公网 80/443（或配置的 HTTPListen/HTTPSListen），并将请求回源到内部端口。其他反代/WAF 进程占用这些端口会导致监听失败或流量绕开 WAF。",
			Evidence: uniqStrings(evid), ManualAction: strings.Join(uniqStrings(mans), "\n"),
		})
	} else {
		pass("public_port_occupied", "公网 80/443 端口占用检查（排除 Nginx 自身）")
	}

	if len(upHits) > 0 {
		var ports []int
		var evid []string
		for p, h := range upHits {
			ports = append(ports, p)
			evid = append(evid, h.desc...)
		}
		sort.Ints(ports)
		add(ConflictItem{
			ID: "upstream_port_occupied", Name: "内部回源端口被占用", Category: "port", Severity: "blocker", Active: true,
			Summary:      fmt.Sprintf("KWAF 内部回源端口 %v 被其他进程占用", ports),
			Detail:       "KWAF 接管后会把站点 vhost 的 listen 改为 127.0.0.1:18080 / 127.0.0.1:18443（或当前配置的回源端口），若这些端口被非 Nginx 进程占用会导致 Nginx 绑定失败。",
			Evidence:     uniqStrings(evid),
			ManualAction: "# 查看占用者并决定是否调整 KWAF 回源端口（config.json 中 upstream_http_port / upstream_https_port）或停掉占用程序：\nss -ltnp | grep -E ':(18080|18443)\\b'",
		})
	} else {
		pass("upstream_port_occupied", "内部回源端口占用检查")
	}
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
