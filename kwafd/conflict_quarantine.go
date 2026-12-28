package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type MovedFileRecord struct {
	Component string `json:"component"`
	OrigPath  string `json:"orig_path"` // 服务器规范路径（不带沙箱前缀）
	BackupRel string `json:"backup_rel"`
	SHA256    string `json:"sha256"`
	Mode      uint32 `json:"mode"`
}

type LineEditRecord struct {
	Token       string `json:"token"`
	LineIndex   int    `json:"line_index"`
	KeptBefore  string `json:"kept_before,omitempty"`
	RemovedPart string `json:"removed_part,omitempty"`
}

type EditedFileRecord struct {
	Component string           `json:"component"`
	Path      string           `json:"path"` // 服务器规范路径
	BackupRel string           `json:"backup_rel"`
	Lines     []LineEditRecord `json:"lines"`
}

type QuarantineManifest struct {
	ID            string             `json:"id"`
	Target        string             `json:"target"`
	Experimental  bool               `json:"experimental"`
	Status        string             `json:"status"` // applying / active / restoring / restore_blocked / restored / rolled_back
	IncludeTotal  bool               `json:"include_total"`
	CreatedAt     int64              `json:"created_at"`
	UpdatedAt     int64              `json:"updated_at"`
	RestoredAt    int64              `json:"restored_at,omitempty"`
	RestoreReason string             `json:"restore_reason,omitempty"`
	DirName       string             `json:"dir_name"`
	BackupDir     string             `json:"backup_dir"` // 规范路径展示
	MovedFiles    []MovedFileRecord  `json:"moved_files"`
	EditedFiles   []EditedFileRecord `json:"edited_files"`
	Notes         string             `json:"notes"`
}

type QuarantineResult struct {
	OK            bool                `json:"ok"`
	Already       bool                `json:"already,omitempty"`
	Msg           string              `json:"msg,omitempty"`
	Error         string              `json:"error,omitempty"`
	Manifest      *QuarantineManifest `json:"manifest,omitempty"`
	BackupDir     string              `json:"backup_dir,omitempty"`
	MovedCount    int                 `json:"moved_count"`
	EditedCount   int                 `json:"edited_count"`
	LineCount     int                 `json:"line_count"`
	Warnings      []string            `json:"warnings,omitempty"`
	Errors        []string            `json:"errors,omitempty"`
	ManualRestore string              `json:"manual_restore,omitempty"`
}

const (
	quarantineTokenPrefix = "KWAF_QUARANTINE:"
	conflictsRootLinux    = "/www/server/kwaf/backups/conflicts"
)

var conflictOpMu sync.Mutex

func (cm *ConflictManager) conflictsRootFS() string {
	return cm.p(conflictsRootLinux)
}

func (cm *ConflictManager) activePointerPath() string {
	return filepath.Join(cm.conflictsRootFS(), "active.json")
}

func (cm *ConflictManager) manifestDirFS(m *QuarantineManifest) string {
	return filepath.Join(cm.conflictsRootFS(), m.DirName)
}

func (cm *ConflictManager) loadActiveManifest() *QuarantineManifest {
	b, err := os.ReadFile(cm.activePointerPath())
	if err != nil {
		return nil
	}
	var m QuarantineManifest
	if err := json.Unmarshal(b, &m); err != nil || m.ID == "" || m.DirName == "" {
		return nil
	}
	// 校验目录名安全，避免被篡改路径
	if strings.ContainsAny(m.DirName, `/\`) || m.DirName == "." || m.DirName == ".." {
		return nil
	}
	if m.Status == "restored" || m.Status == "rolled_back" {
		return nil
	}
	// 若目录内 manifest.json 更新则以目录内为准
	mb, err := os.ReadFile(filepath.Join(cm.manifestDirFS(&m), "manifest.json"))
	if err == nil {
		var inner QuarantineManifest
		if json.Unmarshal(mb, &inner) == nil && inner.ID == m.ID {
			m = inner
		}
	}
	return &m
}

func (cm *ConflictManager) saveManifest(m *QuarantineManifest, setPointer bool) error {
	m.UpdatedAt = time.Now().Unix()
	dir := cm.manifestDirFS(m)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileNew(filepath.Join(dir, "manifest.json"), b, 0600); err != nil {
		return err
	}
	if setPointer {
		return writeFileNew(cm.activePointerPath(), b, 0600)
	}
	return nil
}

func (cm *ConflictManager) acquireDiskLock() (func(), error) {
	if err := os.MkdirAll(cm.conflictsRootFS(), 0700); err != nil {
		return nil, err
	}
	lockDir := filepath.Join(cm.conflictsRootFS(), ".op.lock")
	deadline := time.Now().Add(4 * time.Second)
	for {
		err := os.Mkdir(lockDir, 0700)
		if err == nil {
			_ = os.WriteFile(filepath.Join(lockDir, "pid"), []byte(strconv.Itoa(os.Getpid())), 0600)
			return func() { _ = os.RemoveAll(lockDir) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if st, serr := os.Stat(lockDir); serr == nil && time.Since(st.ModTime()) > 10*time.Minute {
			_ = os.RemoveAll(lockDir)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("另一个冲突隔离/恢复操作正在执行中，请稍后重试")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFilePreserve(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + fmt.Sprintf(".tmp_%d", time.Now().UnixNano())
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode.Perm())
	if err != nil {
		return err
	}
	_, cpErr := io.Copy(out, in)
	cErr := out.Close()
	if cpErr != nil {
		os.Remove(tmp)
		return cpErr
	}
	if cErr != nil {
		os.Remove(tmp)
		return cErr
	}
	_ = os.Chmod(tmp, mode.Perm())
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func writeFileNew(dest string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	if err := atomicWritePreservingMode(dest, data); err != nil {
		return err
	}
	return os.Chmod(dest, mode.Perm())
}

func isDedicatedBTWAFConf(path, content string) bool {
	bn := strings.ToLower(filepath.Base(path))
	if !strings.HasPrefix(bn, "btwaf") || !strings.HasSuffix(bn, ".conf") {
		return false
	}
	if !strings.Contains(strings.ToLower(content), "btwaf") {
		return false
	}
	return hasNoServerOrListenBlock(content)
}

func isDedicatedTotalConf(path, content string) bool {
	if !strings.EqualFold(filepath.Base(path), "total.conf") {
		return false
	}
	low := strings.ToLower(content)
	if !strings.Contains(low, "/www/server/total") && !strings.Contains(low, "bt_total") {
		return false
	}
	return hasNoServerOrListenBlock(content)
}

func hasNoServerOrListenBlock(content string) bool {
	for _, raw := range strings.Split(content, "\n") {
		code := strings.ToLower(strings.TrimSpace(stripNginxComment(raw)))
		if code == "" {
			continue
		}
		for _, st := range splitNginxStatements(code) {
			l := strings.ToLower(st)
			if strings.HasPrefix(l, "server ") || l == "server" || strings.HasPrefix(l, "server{") || strings.HasPrefix(l, "listen ") {
				return false
			}
		}
	}
	return true
}

func shortRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type plannedEdit struct {
	newLines  map[int]string // 原始行号 -> 替换后的行
	records   []LineEditRecord
	origCopy  []byte
	mode      os.FileMode
	component string
}

type plannedMove struct {
	path      string
	sha       string
	mode      os.FileMode
	component string
}

func (cm *ConflictManager) QuarantineBTWAF(confirm string, includeTotal bool) *QuarantineResult {
	if strings.TrimSpace(confirm) != ConfirmQuarantine {
		return &QuarantineResult{OK: false, Error: "确认口令不正确：实验性隔离必须手动输入「" + ConfirmQuarantine + "」，未做任何修改"}
	}
	conflictOpMu.Lock()
	defer conflictOpMu.Unlock()
	unlockDisk, err := cm.acquireDiskLock()
	if err != nil {
		return &QuarantineResult{OK: false, Error: "获取操作锁失败: " + err.Error()}
	}
	defer unlockDisk()

	bin := cm.nginxBinary()
	if bin == "" {
		return &QuarantineResult{OK: false, Error: "未找到 Nginx 可执行文件，无法保证隔离后配置可校验，已拒绝执行（未修改任何文件）"}
	}

	existing := cm.loadActiveManifest()
	if existing != nil && existing.Status != "active" && existing.Status != "restore_blocked" && existing.Status != "applying" {
		existing = nil
	}

	g := cm.buildNginxGraph()
	if g.mainPath == "" {
		return &QuarantineResult{OK: false, Error: "未找到 Nginx 主配置文件（如 /www/server/nginx/conf/nginx.conf），无法确认活动配置范围"}
	}

	planEdits := map[string]*plannedEdit{}
	planMoves := map[string]plannedMove{}
	seq := 0
	tokenPrefixForID := ""

	makeToken := func(id string) string {
		seq++
		return quarantineTokenPrefix + id + ":" + strconv.Itoa(seq) + ":"
	}
	// 先用占位 ID 生成计划，确定目录 ID 后统一替换 token（或先确定 ID 再计划）
	id := ""
	if existing != nil {
		id = existing.ID
	} else {
		id = "btwaf_" + time.Now().Format("20060102_150405") + "_" + shortRandomHex(2)
	}
	tokenPrefixForID = quarantineTokenPrefix + id + ":"
	_ = tokenPrefixForID

	disabledExplicitTargets := map[string]bool{}
	addLineEdit := func(path string, component string, pred func(string) bool) {
		lines, err := readTextLines(path)
		if err != nil {
			return
		}
		st, _ := os.Stat(path)
		mode := os.FileMode(0644)
		if st != nil {
			mode = st.Mode().Perm()
		}
		pe := planEdits[path]
		if pe == nil {
			rawB, _ := os.ReadFile(path)
			pe = &plannedEdit{newLines: map[int]string{}, origCopy: rawB, mode: mode, component: component}
			planEdits[path] = pe
		}
		isBTFile := strings.Contains(strings.ToLower(filepath.Base(path)), "btwaf")
		for idx, raw := range lines {
			if strings.Contains(raw, quarantineTokenPrefix+id+":") {
				continue // 已属于本清单的注释行不重复处理
			}
			code := stripNginxComment(raw)
			if strings.TrimSpace(code) == "" {
				continue
			}
			stmts := splitNginxStatements(code)
			if len(stmts) == 0 {
				continue
			}
			var kept []string
			var removed []string
			for _, s := range stmts {
				p := pred(s)
				if component == "btwaf" {
					p = isBTWAFStatement(s, isBTFile)
				}
				if p {
					removed = append(removed, s)
				} else {
					kept = append(kept, s)
				}
			}
			if len(removed) == 0 {
				continue
			}
			token := makeToken(id)
			enc := base64.RawStdEncoding.EncodeToString([]byte(raw))
			indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
			keptStr := strings.Join(kept, " ")
			removedStr := strings.Join(removed, " ")
			var repl string
			if len(kept) == 0 {
				repl = "# " + token + " " + enc
			} else {
				repl = indent + keptStr + "  # " + token + " " + enc
			}
			pe.newLines[idx] = repl
			pe.records = append(pe.records, LineEditRecord{Token: token, LineIndex: idx, KeptBefore: keptStr, RemovedPart: removedStr})
		}
	}

	// Pass 1：处理显式 include 了 btwaf / total 文件的语句，记录被显式关闭的目标文件。
	for _, path := range g.files {
		lines, err := readTextLines(path)
		if err != nil {
			continue
		}
		needs := false
		for _, raw := range lines {
			code := stripNginxComment(raw)
			for _, s := range splitNginxStatements(code) {
				if !isIncludeStatement(s) {
					continue
				}
				arg := strings.ToLower(parseIncludeArg(s))
				if strings.Contains(arg, "btwaf") || (includeTotal && (strings.Contains(arg, "/www/server/total") || strings.HasSuffix(arg, "/total.conf") || arg == "total.conf")) {
					needs = true
					if !strings.ContainsAny(arg, "*?[") {
						targets := []string{}
						if filepath.IsAbs(arg) {
							targets = append(targets, cm.p(parseIncludeArg(s)))
						} else {
							targets = append(targets, filepath.Join(filepath.Dir(g.mainPath), filepath.FromSlash(parseIncludeArg(s))))
						}
						for _, t := range targets {
							disabledExplicitTargets[filepath.Clean(t)] = true
						}
					}
				}
			}
		}
		if needs {
			addLineEdit(path, "btwaf_include", func(s string) bool {
				if !isIncludeStatement(s) {
					return false
				}
				arg := strings.ToLower(parseIncludeArg(s))
				return strings.Contains(arg, "btwaf") || (includeTotal && (strings.Contains(arg, "/www/server/total") || strings.HasSuffix(arg, "/total.conf") || arg == "total.conf"))
			})
		}
	}

	// Pass 2：处理仍会被通配符或主配置加载的文件。
	for _, path := range g.files {
		if disabledExplicitTargets[filepath.Clean(path)] && !g.viaGlob[filepath.Clean(path)] {
			// 仅被精确路径 include 且 include 行已被注释的目标文件不再活动，原文件保留在磁盘上不移动、不修改
			delete(planEdits, path)
			continue
		}
		// 若该文件本身也计划了 include 行编辑（例如它既包含别人又包含 btwaf），保留其计划并叠加内容计划
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		content := string(b)
		comp := "btwaf"
		dedicated := isDedicatedBTWAFConf(path, content)
		if !dedicated && includeTotal && isDedicatedTotalConf(path, content) {
			dedicated = true
			comp = "total"
		}
		if dedicated {
			// 若 dedicated 文件同时已有 planEdits（内含指向别的 btwaf 文件的 include 行），移动整个文件后该编辑不再需要，移出 planEdits
			delete(planEdits, path)
			if _, exists := planMoves[path]; !exists {
				h, _ := fileSHA256(path)
				st, _ := os.Stat(path)
				mode := os.FileMode(0644)
				if st != nil {
					mode = st.Mode().Perm()
				}
				planMoves[path] = plannedMove{path: path, sha: h, mode: mode, component: comp}
			}
		} else {
			addLineEdit(path, "btwaf", func(s string) bool {
				return isBTWAFStatement(s, strings.Contains(strings.ToLower(filepath.Base(path)), "btwaf"))
			})
			if includeTotal {
				addLineEdit(path, "total", isTotalStatement)
			}
		}
	}
	if len(planMoves) == 0 && len(planEdits) == 0 {
		if existing != nil {
			return &QuarantineResult{OK: true, Already: true, Msg: "当前没有新增需要隔离的官方 WAF 钩子，原隔离备份记录仍然有效。", Manifest: existing, BackupDir: existing.BackupDir, ManualRestore: filepath.Join(cm.manifestDirFS(existing), "manual_restore.sh")}
		}
		return &QuarantineResult{OK: true, Already: true, Msg: "未检测到活动配置中挂载了官方 WAF 钩子，无需隔离（原目录文件未被改动）。", BackupDir: cm.p(conflictsRootLinux)}
	}

	var m *QuarantineManifest
	dir := ""
	prevStatus := ""
	if existing != nil {
		m = existing
		dir = cm.manifestDirFS(m)
		prevStatus = m.Status
	} else {
		m = &QuarantineManifest{
			ID: id, Target: ConflictTargetBTWAF, Experimental: true, Status: "applying",
			IncludeTotal: includeTotal, CreatedAt: time.Now().Unix(), DirName: id,
			BackupDir: confLinuxJoin(conflictsRootLinux, id),
			Notes:     "实验性功能：仅隔离 Nginx 钩子配置，不删除 /www/server/btwaf 数据目录与宝塔插件目录。恢复顺序：先还原移走的文件，再还原行注释标记。",
		}
		dir = cm.manifestDirFS(m)
	}
	origMovedLen := len(m.MovedFiles)
	origEditedLen := len(m.EditedFiles)
	m.Status = "applying"
	m.IncludeTotal = m.IncludeTotal || includeTotal
	_ = os.MkdirAll(filepath.Join(dir, "files"), 0700)
	_ = os.MkdirAll(filepath.Join(dir, "file_backups"), 0700)

	// 快照内存原图，用于任意步骤失败时精确回滚到操作前状态
	preImages := map[string][]byte{}
	for p, pe := range planEdits {
		if len(pe.records) == 0 {
			delete(planEdits, p)
			continue
		}
		preImages[p] = pe.origCopy
	}
	movedNow := []MovedFileRecord{}
	editedNow := []EditedFileRecord{}

	rollback := func() error {
		var errs []string
		// 先恢复移走的文件
		for _, mr := range movedNow {
			orig := cm.p(mr.OrigPath)
			bak := filepath.Join(dir, mr.BackupRel)
			if _, err := os.Stat(bak); err == nil {
				if err := copyFilePreserve(bak, orig, os.FileMode(mr.Mode)); err != nil {
					errs = append(errs, "恢复移走文件失败 "+mr.OrigPath+": "+err.Error())
				}
			}
		}
		// 再写回被编辑文件的操作前完整内容
		for p, data := range preImages {
			if err := atomicWritePreservingMode(p, data); err != nil {
				errs = append(errs, "回滚文件失败 "+p+": "+err.Error())
			}
		}
		return joinErrs(errs)
	}

	failAndRollback := func(stageErr string) *QuarantineResult {
		rbErr := rollback()
		m.MovedFiles = m.MovedFiles[:origMovedLen]
		m.EditedFiles = m.EditedFiles[:origEditedLen]
		if existing != nil {
			if prevStatus != "" && prevStatus != "applying" {
				m.Status = prevStatus
			} else {
				m.Status = "active"
			}
			_ = cm.saveManifest(m, true)
		} else {
			m.Status = "rolled_back"
			_ = cm.saveManifest(m, false)
			_ = os.Remove(cm.activePointerPath())
		}
		// 回滚后验证配置并尽力平滑 reload
		testOut, testErr := cm.execOut(25, bin, "-t")
		reloadNote := ""
		if testErr == nil {
			_, _ = cm.execOut(30, bin, "-s", "reload")
			reloadNote = "回滚后 nginx -t 通过并已重载 Nginx"
		} else {
			reloadNote = "警告：回滚后 nginx -t 仍异常：" + tailStr(testOut, 400)
		}
		if rbErr != nil {
			return &QuarantineResult{OK: false, Error: stageErr + "；回滚出现异常: " + rbErr.Error() + "（" + reloadNote + "）。备份目录：" + cm.disp(dir)}
		}
		return &QuarantineResult{OK: false, Error: stageErr + "（已自动回滚本次隔离的全部改动；" + reloadNote + "）", BackupDir: m.BackupDir}
	}

	// 先备份被编辑文件原图并写入行注释，再移动专用钩子文件
	var fileIdx int
	editedPaths := make([]string, 0, len(planEdits))
	for p := range planEdits {
		editedPaths = append(editedPaths, p)
	}
	sort.Strings(editedPaths)
	for _, p := range editedPaths {
		pe := planEdits[p]
		fileIdx++
		rel := filepath.Join("file_backups", fmt.Sprintf("%03d_%s", fileIdx, filepath.Base(p)))
		if err := copyFilePreserve(p, filepath.Join(dir, rel), pe.mode); err != nil {
			return failAndRollback("备份配置文件失败 " + p + ": " + err.Error())
		}
		lines := strings.Split(string(pe.origCopy), "\n")
		for idx, repl := range pe.newLines {
			if idx >= 0 && idx < len(lines) {
				lines[idx] = repl
			}
		}
		newContent := strings.Join(lines, "\n")
		if !bracesBalanced(newContent) {
			return failAndRollback("注释钩子后花括号配对异常: " + cm.disp(p))
		}
		if err := atomicWritePreservingMode(p, []byte(newContent)); err != nil {
			return failAndRollback("写入配置失败 " + p + ": " + err.Error())
		}
		editedNow = append(editedNow, EditedFileRecord{
			Component: pe.component, Path: cm.disp(p), BackupRel: filepath.ToSlash(rel), Lines: pe.records,
		})
		m.EditedFiles = append(m.EditedFiles, editedNow[len(editedNow)-1])
	}

	moveKeys := make([]string, 0, len(planMoves))
	for p := range planMoves {
		moveKeys = append(moveKeys, p)
	}
	sort.Strings(moveKeys)
	for _, p := range moveKeys {
		pm := planMoves[p]
		fileIdx++
		rel := filepath.Join("files", fmt.Sprintf("%03d_%s", fileIdx, filepath.Base(p)))
		if err := copyFilePreserve(p, filepath.Join(dir, rel), pm.mode); err != nil {
			return failAndRollback("备份钩子文件失败 " + p + ": " + err.Error())
		}
		// 校验备份副本哈希一致后才删除原位置文件
		bakHash, _ := fileSHA256(filepath.Join(dir, rel))
		if bakHash != pm.sha {
			return failAndRollback("钩子文件备份哈希校验不一致: " + cm.disp(p))
		}
		if err := os.Remove(p); err != nil {
			return failAndRollback("移出钩子文件失败 " + p + ": " + err.Error())
		}
		mr := MovedFileRecord{Component: pm.component, OrigPath: cm.disp(p), BackupRel: filepath.ToSlash(rel), SHA256: pm.sha, Mode: uint32(pm.mode.Perm())}
		movedNow = append(movedNow, mr)
		m.MovedFiles = append(m.MovedFiles, mr)
	}

	// 落盘中间状态与独立恢复脚本（即使此时进程中断也能离线恢复）
	_ = cm.writeManualRestoreScript(dir, m)
	if err := cm.saveManifest(m, true); err != nil {
		return failAndRollback("保存隔离清单失败: " + err.Error())
	}

	// 验证活动配置中不再残留 btwaf 钩子
	postGraph := cm.buildNginxGraph()
	_, _, postBTWAF := cm.scanBTWAFHooks(postGraph)
	if postBTWAF > 0 {
		return failAndRollback(fmt.Sprintf("隔离后活动 Nginx 配置中仍检测到 %d 处 btwaf 钩子（可能存在特殊包含写法）", postBTWAF))
	}

	if out, err := cm.execOut(25, bin, "-t"); err != nil {
		return failAndRollback("隔离后 nginx -t 校验未通过: " + strings.TrimSpace(tailStr(out, 600)))
	}
	if err, warn := cm.reloadAfterConflictChange(bin); err != nil {
		return failAndRollback("隔离后 Nginx 平滑重载失败: " + err.Error())
	} else if warn != "" {
		m.Notes += " | " + warn
	}

	m.Status = "active"
	if err := cm.saveManifest(m, true); err != nil {
		return failAndRollback("更新隔离清单状态失败: " + err.Error())
	}
	cm.sumMu.Lock()
	cm.sumCache = nil
	cm.sumMu.Unlock()

	res := &QuarantineResult{
		OK: true, Msg: fmt.Sprintf("已完成实验性隔离与备份：本次移出 %d 个钩子文件、注释 %d 个文件中的 %d 处配置，nginx -t 通过并已平滑重载。", len(movedNow), len(editedNow), countLineRecords(editedNow)),
		Manifest: m, BackupDir: m.BackupDir, MovedCount: len(movedNow), EditedCount: len(editedNow), LineCount: countLineRecords(editedNow),
		ManualRestore: filepath.ToSlash(filepath.Join(dir, "manual_restore.sh")),
	}
	if len(res.ManualRestore) > 0 {
		res.ManualRestore = cm.disp(res.ManualRestore)
	}
	log.Printf("[kwafd] 实验性隔离 btwaf 完成 id=%s moved=%d edited=%d", m.ID, len(movedNow), len(editedNow))
	return res
}

func confLinuxJoin(a, b string) string {
	return strings.TrimSuffix(a, "/") + "/" + strings.TrimLeft(b, "/")
}

func countLineRecords(list []EditedFileRecord) int {
	n := 0
	for _, e := range list {
		n += len(e.Lines)
	}
	return n
}

func joinErrs(errs []string) error {
	if len(errs) == 0 {
		return nil
	}
	return errors.New(strings.Join(errs, "; "))
}

func tailStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}

func (cm *ConflictManager) nginxMasterRunning() bool {
	if cm.root != "" {
		if os.Getenv("KWAF_FAKE_NGINX_STOPPED") == "1" {
			return false
		}
		return true
	}
	pids, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		return true
	}
	for _, p := range pids {
		b, err := os.ReadFile(p)
		if err == nil && strings.Contains(string(b), "nginx: master process") {
			return true
		}
	}
	return false
}

func (cm *ConflictManager) reloadAfterConflictChange(bin string) (error, string) {
	out, err := cm.execOut(30, bin, "-s", "reload")
	if err == nil {
		return nil, ""
	}
	if cm.root == "" {
		if out2, err2 := cm.execOut(30, "systemctl", "reload", "nginx"); err2 == nil {
			return nil, ""
		} else {
			out = out + " / systemctl: " + out2
		}
	}
	if !cm.nginxMasterRunning() {
		return nil, "nginx -t 校验已通过；Nginx 主进程当前未在运行，已跳过平滑重载（启动 Nginx 后即生效）"
	}
	return errors.New(tailStr(out, 500)), ""
}

func (cm *ConflictManager) writeManualRestoreScript(dir string, m *QuarantineManifest) error {
	script := buildManualRestoreScript(m)
	p := filepath.Join(dir, "manual_restore.sh")
	if err := os.WriteFile(p, []byte(script), 0700); err != nil {
		return err
	}
	readme := fmt.Sprintf(`宝塔官方 WAF（btwaf）Nginx 钩子隔离备份说明（KWAF 实验性功能）
====================================================================
备份编号：%s
备份时间：%s

本目录包含：
- manifest.json       精确清单（原文件 SHA256、行级 base64 原文标记）
- files/              被整体移出的 Nginx 钩子配置原文件
- file_backups/       被行级注释文件的完整操作前副本（仅作人工比对参考）
- manual_restore.sh   独立恢复脚本（不依赖 KWAF 服务或 Python 插件是否存在）

恢复方式优先级：
1. 宝塔面板 KWAF → 全局设置 → 冲突检测 → 恢复官方 WAF
2. 终端执行：kwaf conflicts restore
3. 上述均不可用时执行独立脚本：
   bash %s/manual_restore.sh
   若官方 WAF 在隔离期间被面板“修复/重装”重新生成了同名文件，独立恢复脚本不会覆盖新文件，
   而是将恢复内容写到 <原路径>.kwaf_restore 并提示人工比对，防止误覆盖。

注意：恢复后 /www/server/btwaf 原数据与宝塔插件目录始终未被删除或移动，恢复钩子即可回到隔离前状态。
`, m.ID, time.Unix(m.CreatedAt, 0).Format("2006-01-02 15:04:05"), cm.disp(dir))
	return os.WriteFile(filepath.Join(dir, "恢复说明.txt"), []byte(readme), 0644)
}

func buildManualRestoreScript(m *QuarantineManifest) string {
	_ = m
	return `#!/usr/bin/env bash
# KWAF 生成的官方 WAF 独立恢复脚本（不依赖 KWAF 守护进程或宝塔插件）
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_PREFIX="${ROOT_PREFIX:-}"
if [ "${1:-}" = "--root" ] && [ -n "${2:-}" ]; then ROOT_PREFIX="${2%/}"; fi
python3 - "$DIR" "$ROOT_PREFIX" <<'PY'
import base64, hashlib, json, os, re, shutil, sys, tempfile

d, root = sys.argv[1], sys.argv[2]
m = json.load(open(os.path.join(d, "manifest.json"), encoding="utf-8"))

def rp(p):
    p = p.replace("/", os.sep)
    if root:
        return os.path.join(root, p.lstrip(os.sep))
    return p

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for ch in iter(lambda: f.read(65536), b""):
            h.update(ch)
    return h.hexdigest()

def atomic_write(path, data, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".kwaf_restore_", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode & 0o777)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

errors = []
# 1. 先还原整体移出的文件（同一路径只取最后一条记录）
latest = {}
for rec in m.get("moved_files") or []:
    latest[rec["orig_path"]] = rec
for orig in sorted(latest):
    rec = latest[orig]
    bak = os.path.join(d, rec["backup_rel"].replace("/", os.sep))
    dst = rp(orig)
    if not os.path.isfile(bak):
        if os.path.isfile(dst) and sha(dst) == rec["sha256"]:
            continue
        errors.append("缺少备份文件: " + bak)
        continue
    bdata = open(bak, "rb").read()
    if sha(bak) != rec["sha256"]:
        errors.append("备份文件哈希不一致: " + bak)
        continue
    if os.path.isfile(dst):
        if sha(dst) == rec["sha256"]:
            continue
        side = dst + ".kwaf_restore"
        atomic_write(side, bdata, rec["mode"])
        errors.append("原路径已存在新文件未覆盖，备份已写到: " + side + "（原备份仍在 " + bak + "）")
        continue
    atomic_write(dst, bdata, rec["mode"])

# 2. 再还原行注释标记（按 token 精确定位，保留文件其余改动）
by_path = {}
for rec in m.get("edited_files") or []:
    by_path.setdefault(rec["path"], []).extend(rec.get("lines") or [])
for path, lrecs in sorted(by_path.items()):
    dst = rp(path)
    if not os.path.isfile(dst):
        errors.append("待恢复的目标文件不存在: " + path)
        continue
    raw_bytes = open(dst, "rb").read()
    lines = raw_bytes.decode("utf-8", "surrogateescape").split("\n")
    changed = False
    for lr in lrecs:
        tok = lr["token"]
        orig = None
        found = -1
        for i, ln in enumerate(lines):
            pos = ln.find(tok)
            if pos >= 0:
                b64 = ln[pos + len(tok):].strip().split()[0] if ln[pos + len(tok):].strip() else ""
                try:
                    orig = base64.b64decode(b64.encode() + b"=" * (-len(b64) % 4)).decode("utf-8", "surrogateescape")
                except Exception as e:
                    errors.append("解码原始行失败 " + path + ": " + str(e))
                found = i
                break
        if found < 0:
            # 查找 manifest 相邻行号附近是否已被手工恢复
            already = any(ln == lr.get("_orig", "") for ln in lines) if lr.get("_orig") else False
            if not already:
                errors.append("未找到行标记（可能已被手工改动）: " + path + " token=" + tok)
            continue
        if orig is not None:
            hpos = lines[found].rfind("# " + tok)
            if hpos < 0:
                hpos = lines[found].find(tok)
            cur_code = lines[found][:hpos].strip() if hpos >= 0 else lines[found].strip()
            kept_before = lr.get("kept_before", "")
            removed_part = lr.get("removed_part", "")
            if cur_code == kept_before or not removed_part or not cur_code:
                lines[found] = orig
            else:
                raw_ln = lines[found]
                indent = raw_ln[:len(raw_ln) - len(raw_ln.lstrip(" \t"))]
                lines[found] = indent + cur_code + " " + removed_part
            changed = True
    if changed:
        st = os.stat(dst)
        atomic_write(dst, "\n".join(lines).encode("utf-8", "surrogateescape"), st.st_mode)

for e in errors:
    print("[restore] " + e)
print("RESTORE_DONE errors=%d" % len(errors))
sys.exit(2 if errors else 0)
PY
RC=$?
NGINX_BIN="${KWAF_NGINX_BIN:-/www/server/nginx/sbin/nginx}"
if [ ! -x "$NGINX_BIN" ]; then NGINX_BIN="$(command -v nginx 2>/dev/null || true)"; fi
if [ -n "$NGINX_BIN" ] && "$NGINX_BIN" -t; then
    if [ "$RC" -eq 0 ]; then
        "$NGINX_BIN" -s reload 2>/dev/null || true
    fi
    echo "nginx -t OK"
else
    echo "警告：nginx -t 未通过，请检查配置或查看 $DIR/恢复说明.txt" >&2
    exit 1
fi
if [ "$RC" -ne 0 ]; then
    echo "部分内容需人工核对（见上方 [restore] 提示），详细备份位于 $DIR" >&2
    exit "$RC"
fi
echo "官方 WAF Nginx 配置已恢复。"
`
}

func (cm *ConflictManager) RestoreBTWAF(confirm string, reason string) *QuarantineResult {
	if strings.TrimSpace(confirm) != ConfirmRestore {
		return &QuarantineResult{OK: false, Error: "确认口令不正确：恢复操作需要输入「" + ConfirmRestore + "」，未做任何修改"}
	}
	conflictOpMu.Lock()
	defer conflictOpMu.Unlock()
	unlockDisk, err := cm.acquireDiskLock()
	if err != nil {
		return &QuarantineResult{OK: false, Error: "获取操作锁失败: " + err.Error()}
	}
	defer unlockDisk()

	m := cm.loadActiveManifest()
	if m == nil {
		return &QuarantineResult{OK: true, Already: true, Msg: "当前没有处于隔离状态的官方 WAF 备份记录，无需恢复。"}
	}
	if reason == "" {
		reason = "manual"
	}
	dir := cm.manifestDirFS(m)
	res := &QuarantineResult{OK: false, BackupDir: m.BackupDir, ManualRestore: cm.disp(filepath.Join(dir, "manual_restore.sh"))}

	// 预检阶段：只在内存计算，不做任何文件写入，保证要么全改要么不改
	latestMoves := map[string]MovedFileRecord{}
	for _, mr := range m.MovedFiles {
		latestMoves[mr.OrigPath] = mr
	}
	var moveOrder []string
	for orig := range latestMoves {
		moveOrder = append(moveOrder, orig)
	}
	sort.Strings(moveOrder)

	type moveWrite struct {
		dst  string
		data []byte
		mode os.FileMode
	}
	var moveWrites []moveWrite
	for _, orig := range moveOrder {
		rec := latestMoves[orig]
		bak := filepath.Join(dir, filepath.FromSlash(rec.BackupRel))
		dst := cm.p(rec.OrigPath)
		bakExists := false
		if st, err := os.Stat(bak); err == nil && !st.IsDir() {
			bakExists = true
		}
		if !bakExists {
			if b, err := os.ReadFile(dst); err == nil {
				h := sha256.Sum256(b)
				if hex.EncodeToString(h[:]) == rec.SHA256 {
					continue // 原位置已是目标文件，视为已恢复
				}
			}
			res.Errors = append(res.Errors, "备份副本缺失且原位置文件不一致："+rec.OrigPath)
			continue
		}
		if bh, err := fileSHA256(bak); err != nil || bh != rec.SHA256 {
			res.Errors = append(res.Errors, "备份副本校验失败："+rec.OrigPath)
			continue
		}
		if cur, err := os.ReadFile(dst); err == nil {
			h := sha256.Sum256(cur)
			if hex.EncodeToString(h[:]) == rec.SHA256 {
				continue // 已存在内容完全一致的文件，幂等跳过
			}
			res.Errors = append(res.Errors, fmt.Sprintf("原路径 %s 已被重新生成或修改（内容不同），为避免覆盖您的新配置已中止恢复。处理办法：先把这个新文件 mv 到 /root/ 备份，或确认不要它后删除，再重新点「恢复」；KWAF 隔离备份完好保存在 %s", rec.OrigPath, m.BackupDir))
			continue
		}
		data, err := os.ReadFile(bak)
		if err != nil {
			res.Errors = append(res.Errors, "读取备份失败 "+rec.OrigPath+": "+err.Error())
			continue
		}
		moveWrites = append(moveWrites, moveWrite{dst: dst, data: data, mode: os.FileMode(rec.Mode)})
	}

	// 汇总每个文件的行标记记录
	byPath := map[string][]LineEditRecord{}
	pathOrder := []string{}
	for _, er := range m.EditedFiles {
		if _, ok := byPath[er.Path]; !ok {
			pathOrder = append(pathOrder, er.Path)
		}
		byPath[er.Path] = append(byPath[er.Path], er.Lines...)
	}
	sort.Strings(pathOrder)
	type editWrite struct {
		path string
		data []byte
	}
	var editWrites []editWrite
	restoredLineTotal := 0

	for _, p := range pathOrder {
		dst := cm.p(p)
		raw, err := os.ReadFile(dst)
		if err != nil {
			res.Errors = append(res.Errors, "待恢复行标记的文件已不存在："+p+"（可在 "+m.BackupDir+" 的 file_backups 中找到原始副本）")
			continue
		}
		lines := strings.Split(string(raw), "\n")
		changed := false
		fileErrBefore := len(res.Errors)
		for _, lr := range byPath[p] {
			orig := ""
			foundIdx := -1
			decodeErr := false
			for i, ln := range lines {
				idx := strings.Index(ln, lr.Token)
				if idx < 0 {
					continue
				}
				b64 := strings.TrimSpace(ln[idx+len(lr.Token):])
				dec, derr := base64.RawStdEncoding.DecodeString(b64)
				if derr != nil {
					res.Errors = append(res.Errors, "行标记解码失败 "+p+": "+derr.Error())
					decodeErr = true
					break
				}
				orig = string(dec)
				foundIdx = i
				break
			}
			if decodeErr {
				continue
			}
			if foundIdx < 0 {
				// 幂等：若原始行或钩子语句已经存在于文件中（例如人工已取消注释），视为已恢复
				already := false
				for _, ln := range lines {
					if (ln == orig && orig != "") || (lr.RemovedPart != "" && strings.Contains(ln, lr.RemovedPart) && strings.TrimSpace(stripNginxComment(ln)) != "") {
						already = true
						break
					}
				}
				if !already {
					res.Errors = append(res.Errors, "未找到恢复标记 "+lr.Token+"（文件 "+p+" 可能被外部程序整体重写，可人工参考备份目录 file_backups 中的副本恢复）")
				}
				continue
			}
			curCode := strings.TrimSpace(stripNginxComment(lines[foundIdx]))
			switch {
			case curCode == lr.KeptBefore:
				lines[foundIdx] = orig // 非钩子部分未变，精确还原原始整行字节
			case lr.RemovedPart != "" && curCode != "":
				// 隔离后同一行的非钩子语句被改过（如 listen 端口调整），保留当前非钩子部分并补回钩子
				curLine := lines[foundIdx]
				indent := curLine[:len(curLine)-len(strings.TrimLeft(curLine, " \t"))]
				lines[foundIdx] = indent + curCode + " " + lr.RemovedPart
			default:
				lines[foundIdx] = orig
			}
			changed = true
			restoredLineTotal++
		}
		if len(res.Errors) > fileErrBefore {
			continue
		}
		if changed {
			newContent := strings.Join(lines, "\n")
			if !bracesBalanced(newContent) {
				res.Errors = append(res.Errors, "恢复后花括号配对异常："+p)
				continue
			}
			editWrites = append(editWrites, editWrite{path: dst, data: []byte(newContent)})
		}
	}

	if len(res.Errors) > 0 {
		m.Status = "restore_blocked"
		_ = cm.saveManifest(m, true)
		res.OK = false
		res.Error = fmt.Sprintf("恢复前预检发现 %d 个问题，未修改任何文件（原隔离记录与备份均完整保留）：\n- %s", len(res.Errors), strings.Join(res.Errors, "\n- "))
		return res
	}

	// 预检全部通过，开始落盘并记录回滚快照
	preSnap := map[string][]byte{}
	track := func(p string) {
		if _, ok := preSnap[p]; !ok {
			if b, err := os.ReadFile(p); err == nil {
				preSnap[p] = b
			} else {
				preSnap[p] = nil
			}
		}
	}
	rollbackRestore := func() {
		for p, b := range preSnap {
			if b == nil {
				_ = os.Remove(p)
			} else {
				_ = atomicWritePreservingMode(p, b)
			}
		}
	}

	m.Status = "restoring"
	_ = cm.saveManifest(m, true)

	for _, w := range moveWrites {
		track(w.dst)
		if err := writeFileNew(w.dst, w.data, w.mode); err != nil {
			rollbackRestore()
			m.Status = "restore_blocked"
			_ = cm.saveManifest(m, true)
			res.Error = "写入恢复文件失败（已回滚本次恢复动作）: " + err.Error()
			return res
		}
	}
	for _, w := range editWrites {
		track(w.path)
		if err := atomicWritePreservingMode(w.path, w.data); err != nil {
			rollbackRestore()
			m.Status = "restore_blocked"
			_ = cm.saveManifest(m, true)
			res.Error = "恢复行注释失败（已回滚本次恢复动作）: " + err.Error()
			return res
		}
	}

	bin := cm.nginxBinary()
	if bin != "" {
		if out, err := cm.execOut(25, bin, "-t"); err != nil {
			rollbackRestore()
			m.Status = "active"
			_ = cm.saveManifest(m, true)
			res.Error = "恢复后 nginx -t 未通过，已回滚为隔离状态以保护网站访问: " + tailStr(out, 500)
			return res
		}
		if err, warn := cm.reloadAfterConflictChange(bin); err != nil {
			rollbackRestore()
			_, _ = cm.execOut(30, bin, "-s", "reload")
			m.Status = "active"
			_ = cm.saveManifest(m, true)
			res.Error = "恢复后 Nginx 平滑重载失败，已回滚为隔离状态: " + err.Error()
			return res
		} else if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
	}

	m.Status = "restored"
	m.RestoredAt = time.Now().Unix()
	m.RestoreReason = reason
	_ = cm.saveManifest(m, false)
	// 归档 active.json 指针（移出 active 文件名，loadActiveManifest 将不再读到）
	_ = os.Rename(cm.activePointerPath(), filepath.Join(dir, "restored_active_pointer.json"))
	cm.sumMu.Lock()
	cm.sumCache = nil
	cm.sumMu.Unlock()

	uniqMoveCount := len(moveWrites) // 实际写入的文件数（已存在的未计入）
	_ = uniqMoveCount
	res.OK = true
	res.Manifest = m
	res.MovedCount = len(latestMoves)
	res.EditedCount = len(editWrites)
	res.LineCount = restoredLineTotal
	res.Msg = fmt.Sprintf("已恢复官方 WAF（btwaf）Nginx 配置：核对/还原 %d 个钩子文件路径、还原 %d 处行配置，nginx -t 通过并已平滑重载。历史备份清单留存于 %s。", len(latestMoves), restoredLineTotal, m.BackupDir)
	log.Printf("[kwafd] 官方 WAF 隔离恢复完成 id=%s reason=%s", m.ID, reason)
	return res
}

func runConflictMaintenanceCLI(args []string) bool {
	if len(args) == 0 {
		return false
	}
	mode := args[0]
	if mode != "--conflict-scan" && mode != "--conflict-status" && mode != "--conflict-quarantine" && mode != "--conflict-restore" {
		return false
	}
	fs := flag.NewFlagSet("conflict", flag.ContinueOnError)
	deep := fs.Bool("deep", false, "深度检测")
	confirm := fs.String("confirm", "", "确认口令")
	includeTotal := fs.Bool("include-total", false, "同时处理 total 统计钩子")
	reason := fs.String("reason", "manual", "恢复原因")
	_ = fs.Parse(args[1:])

	log.SetOutput(os.Stderr) // 离线维护命令的 stdout 只输出 JSON，日志走 stderr
	cm := NewConflictManager()
	out := interface{}(nil)
	ok := false
	switch mode {
	case "--conflict-scan":
		out = cm.Scan(*deep)
		ok = true
	case "--conflict-status":
		out = map[string]interface{}{"ok": true, "summary": cm.Summary()}
		ok = true
	case "--conflict-quarantine":
		r := cm.QuarantineBTWAF(*confirm, *includeTotal)
		out = r
		ok = r.OK
	case "--conflict-restore":
		r := cm.RestoreBTWAF(*confirm, *reason)
		out = r
		ok = r.OK
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	if !ok {
		os.Exit(1)
	}
	return true
}
