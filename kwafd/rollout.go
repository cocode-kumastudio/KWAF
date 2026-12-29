package main

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type rolloutSession struct {
	ID            string  `json:"id"`
	Reason        string  `json:"reason"`
	StartUnix     int64   `json:"start_unix"`
	DeadlineUnix  int64   `json:"deadline_unix"`
	MonitorSec    int     `json:"monitor_sec"`
	ThresholdPct  float64 `json:"threshold_pct"`
	SnapDir       string  `json:"snap_dir"`
	PrevCfg       *Config `json:"-"`
	SampleCount   int64   `json:"sample_count"`
	Err5xx        int64   `json:"err_5xx"`
	LatencyMsSum  int64   `json:"latency_ms_sum"`
	TLSFailDelta  int64   `json:"tls_fail_delta"`
	RollbackCount int     `json:"rollback_count"`
}

type rolloutRecord struct {
	ID         string  `json:"id"`
	Reason     string  `json:"reason"`
	CreatedAt  string  `json:"created_at"`
	Unix       int64   `json:"unix"`
	FilesCount int     `json:"files_count"`
	Status     string  `json:"status"` // monitoring / healthy / rolled_back / manual_rollback / superseded
	Message    string  `json:"message"`
	ErrorRate  float64 `json:"error_rate_pct"`
	Samples    int64   `json:"samples"`
}

type RolloutManager struct {
	mu           sync.Mutex
	baseDir      string
	recordsDir   string
	active       *rolloutSession
	tlsFails     atomic.Int64
	tlsBase      int64
	skipNginxCmd bool
}

func newRolloutManager(baseDir string) *RolloutManager {
	return &RolloutManager{
		baseDir:    baseDir,
		recordsDir: dataFilePath("rollout_history.json"),
	}
}

func (rm *RolloutManager) snapshotFiles() (map[string][]byte, map[string]string, error) {
	files := map[string][]byte{}
	meta := map[string]string{} // original path -> relative stored name

	// 1. 所有宝塔 vhost 配置（含被接管改写与未改写的）
	entries, _ := os.ReadDir(VhostDir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		p := filepath.Join(VhostDir, e.Name())
		b, err := os.ReadFile(p)
		if err == nil {
			rel := "vhost_" + e.Name()
			files[rel] = b
			meta[rel] = p
		}
	}
	// 2. Nginx 主配置与接管备份清单
	for _, extra := range []string{
		"/www/server/nginx/conf/nginx.conf",
		filepath.Join(BackupDir, "manifest.json"),
	} {
		if b, err := os.ReadFile(extra); err == nil {
			rel := "extra_" + strings.NewReplacer("/", "_", ".", "_").Replace(extra)
			files[rel] = b
			meta[rel] = extra
		}
	}
	return files, meta, nil
}

// beforeApply 在配置变更生效前创建快照并开启监控窗口
func (rm *RolloutManager) beforeApply(a *App, next *Config, reason string) {
	if next.Advanced.RolloutDisabled {
		return
	}
	now := time.Now()
	snapID := fmt.Sprintf("r%d_%s", now.UnixNano(), shortHex(now.UnixNano()))
	snapDir := filepath.Join(rm.baseDir, snapID)
	if err := os.MkdirAll(filepath.Join(snapDir, "blobs"), 0700); err != nil {
		log.Printf("[kwafd] 灰度快照创建目录失败: %v", err)
		return
	}
	files, meta, _ := rm.snapshotFiles()
	for rel, b := range files {
		_ = os.WriteFile(filepath.Join(snapDir, "blobs", rel), b, 0600)
	}
	_ = saveJSONAtomic(filepath.Join(snapDir, "meta.json"), map[string]interface{}{
		"id": snapID, "time": now.Format(time.RFC3339), "reason": reason, "paths": meta,
	}, 0600)
	prevCfg := cloneConfig(a.getConfig())
	_ = saveJSONAtomic(filepath.Join(snapDir, "config.json"), prevCfg, 0600)

	rec := rolloutRecord{
		ID: snapID, Reason: reason, CreatedAt: now.Format("2006-01-02 15:04:05"),
		Unix: now.Unix(), FilesCount: len(files), Status: "healthy", Message: "快照已创建",
	}

	if next.ProxyEnabled {
		monitorSec := next.Advanced.RolloutMonitorSec
		sess := &rolloutSession{
			ID: snapID, Reason: reason, StartUnix: now.Unix(), DeadlineUnix: now.Add(time.Duration(monitorSec) * time.Second).Unix(),
			MonitorSec: monitorSec, ThresholdPct: next.Advanced.RolloutErrorRatePct,
			SnapDir: snapDir, PrevCfg: prevCfg,
		}
		rm.mu.Lock()
		old := rm.active
		rm.active = sess
		rm.tlsBase = rm.tlsFails.Load()
		rm.mu.Unlock()
		if old != nil {
			rm.updateRecord(old.ID, func(r *rolloutRecord) {
				if r.Status == "monitoring" {
					r.Status = "superseded"
					r.Message = "被后续新配置变更取代"
				}
			})
		}
		rec.Status = "monitoring"
		rec.Message = fmt.Sprintf("快照完成，进入 %d 秒自动熔断监控（5xx 阈值 %.1f%%）", monitorSec, next.Advanced.RolloutErrorRatePct)
	}

	rm.appendRecord(rec)
	rm.pruneOldSnapshots(10)
}

func (rm *RolloutManager) appendRecord(rec rolloutRecord) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	_ = rm.appendRecordLocked(rec)
}

func (rm *RolloutManager) appendRecordLocked(rec rolloutRecord) error {
	list := rm.readRecordsUnlocked()
	for i := range list {
		if list[i].ID == rec.ID {
			list[i] = rec
			return saveJSONAtomic(rm.recordsDir, list, 0600)
		}
	}
	list = append(list, rec)
	if len(list) > 100 {
		list = list[len(list)-100:]
	}
	return saveJSONAtomic(rm.recordsDir, list, 0600)
}

func (rm *RolloutManager) readRecordsUnlocked() []rolloutRecord {
	b, err := os.ReadFile(rm.recordsDir)
	if err != nil {
		return nil
	}
	var out []rolloutRecord
	_ = json.Unmarshal(b, &out)
	return out
}

func (rm *RolloutManager) ListRecords(limit int) []rolloutRecord {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	list := rm.readRecordsUnlocked()
	sort.Slice(list, func(i, j int) bool { return list[i].Unix > list[j].Unix })
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list
}

func (rm *RolloutManager) updateRecord(id string, fn func(*rolloutRecord)) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	list := rm.readRecordsUnlocked()
	for i := range list {
		if list[i].ID == id {
			fn(&list[i])
			_ = saveJSONAtomic(rm.recordsDir, list, 0600)
			return
		}
	}
}

func (rm *RolloutManager) pruneOldSnapshots(keep int) {
	entries, err := os.ReadDir(rm.baseDir)
	if err != nil || len(entries) <= keep {
		return
	}
	type item struct {
		name string
		ts   int64
	}
	var dirs []item
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(rm.baseDir, e.Name())
		st, err := os.Stat(p)
		if err == nil {
			dirs = append(dirs, item{e.Name(), st.ModTime().UnixNano()})
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].ts > dirs[j].ts })
	for i := keep; i < len(dirs); i++ {
		_ = os.RemoveAll(filepath.Join(rm.baseDir, dirs[i].name))
	}
}

func (rm *RolloutManager) RecordUpstream(status int, dur time.Duration) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	s := rm.active
	if s == nil {
		return
	}
	s.SampleCount++
	s.LatencyMsSum += dur.Milliseconds()
	if status >= 500 {
		s.Err5xx++
	}
}

func (rm *RolloutManager) NoteTLSHandshakeFailure() {
	rm.tlsFails.Add(1)
}

func (rm *RolloutManager) Snapshot() map[string]interface{} {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	out := map[string]interface{}{
		"monitoring":     rm.active != nil,
		"tls_fail_total": rm.tlsFails.Load(),
	}
	if rm.active != nil {
		s := *rm.active
		s.PrevCfg = nil
		out["session"] = &s
	}
	return out
}

// RestoreSnapshot 将快照保存的所有配置文件原子恢复并 reload Nginx
func (rm *RolloutManager) RestoreSnapshot(a *App, snapDir string) error {
	metaRaw, err := os.ReadFile(filepath.Join(snapDir, "meta.json"))
	if err != nil {
		return fmt.Errorf("快照元数据读取失败: %v", err)
	}
	var meta struct {
		Paths map[string]string `json:"paths"`
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return err
	}
	// 先写回 vhost 与 manifest 但不写 nginx.conf 主文件（最后校验），防止部分失败
	for rel, orig := range meta.Paths {
		b, err := os.ReadFile(filepath.Join(snapDir, "blobs", rel))
		if err != nil {
			return fmt.Errorf("快照文件缺失 %s: %v", rel, err)
		}
		if strings.Contains(filepath.Base(orig), "nginx.conf") {
			continue
		}
		if err := atomicWritePreservingMode(orig, b); err != nil {
			return fmt.Errorf("恢复快照文件失败 %s: %v", orig, err)
		}
	}
	nginxBin := ""
	if !rm.skipNginxCmd {
		nginxBin = findNginxBinary()
	}
	if nginxBin != "" {
		if err := a.nginx.testConfig(nginxBin); err != nil {
			return fmt.Errorf("快照配置校验未通过，已中止 nginx 重载: %v", err)
		}
	}
	// 校验通过后写入 nginx.conf 并 reload
	for rel, orig := range meta.Paths {
		if !strings.Contains(filepath.Base(orig), "nginx.conf") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(snapDir, "blobs", rel))
		if err == nil {
			_ = atomicWritePreservingMode(orig, b)
		}
	}
	if nginxBin != "" {
		if err := a.nginx.reloadNginx(nginxBin); err != nil {
			return err
		}
	}
	return nil
}

// tick 由后台定时器调用，检测熔断条件并执行自动回滚
func (rm *RolloutManager) tick(a *App) {
	rm.mu.Lock()
	s := rm.active
	if s == nil {
		rm.mu.Unlock()
		return
	}
	now := time.Now().Unix()
	tlsDelta := rm.tlsFails.Load() - rm.tlsBase
	s.TLSFailDelta = tlsDelta
	shouldRollback, expired, reason, rate := evaluateRolloutState(s, now, tlsDelta)

	if !shouldRollback && !expired {
		rm.mu.Unlock()
		return
	}
	rm.active = nil
	rm.mu.Unlock()

	id := s.ID
	errRate := rate
	samples := s.SampleCount
	if shouldRollback {
		// 仅当故障期间配置未被再次修改时自动回滚（若期间已有健康新变更，更新其基线即可）
		if err := a.performRollback(s.PrevCfg, snapDirOf(s)); err != nil {
			log.Printf("[kwafd] 自动回滚执行异常: %v", err)
			a.events.Add(SecurityEvent{
				IP: "127.0.0.1", Category: "rollout", Action: "alert", Mode: "system",
				RuleMsg: "自动回滚部分步骤失败", Detail: reason + " | 回滚错误: " + err.Error(),
			})
			rm.updateRecord(id, func(r *rolloutRecord) {
				r.Status = "rollback_error"
				r.Message = reason + "；回滚异常: " + err.Error()
			})
			return
		}
		a.events.Add(SecurityEvent{
			IP: "127.0.0.1", Category: "rollout", Action: "rollback", Mode: "system",
			RuleMsg: "触发自动熔断回滚，已恢复上一稳定配置", Detail: reason,
		})
		log.Printf("[kwafd] 已自动熔断回滚快照 %s: %s", id, reason)
		rm.updateRecord(id, func(r *rolloutRecord) {
			r.Status = "rolled_back"
			r.Message = "已自动回滚：" + reason
			r.ErrorRate = errRate
			r.Samples = samples
		})
		return
	}
	rm.updateRecord(id, func(r *rolloutRecord) {
		r.Status = "healthy"
		r.Message = fmt.Sprintf("监控期平稳结束（样本 %d，5xx 率 %.2f%%）", samples, rate)
		r.ErrorRate = errRate
		r.Samples = samples
	})
}

func evaluateRolloutState(s *rolloutSession, now, tlsDelta int64) (shouldRollback, expired bool, reason string, rate float64) {
	if s.SampleCount >= 20 {
		rate = float64(s.Err5xx) * 100.0 / float64(s.SampleCount)
	}
	if tlsDelta >= 30 {
		shouldRollback = true
		reason = fmt.Sprintf("变更后 TLS 握手失败激增（%d 次，疑似证书/SSL 配置异常）", tlsDelta)
	} else if s.SampleCount >= 20 && rate >= s.ThresholdPct {
		shouldRollback = true
		reason = fmt.Sprintf("上游 5xx 错误率达 %.1f%%（阈值 %.1f%%，样本 %d）", rate, s.ThresholdPct, s.SampleCount)
	}
	expired = now >= s.DeadlineUnix
	return
}

func snapDirOf(s *rolloutSession) string { return s.SnapDir }

// inCanary 按 IP + salt 一致性哈希判断该请求是否落在灰度比例内
func inCanary(ip string, percent int) bool {
	if percent <= 0 || percent >= 100 {
		return true
	}
	bucket := int(crc32.ChecksumIEEE([]byte("kwaf-rollout-v1|"+ip)) % 100)
	return bucket < percent
}

func shortHex(v int64) string {
	s := strconv.FormatInt(v, 16)
	if len(s) > 6 {
		return s[len(s)-6:]
	}
	return s
}

func (a *App) performRollback(prevCfg *Config, snapDir string) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()

	// 若上一配置开启了接管，先恢复原 vhost 与 manifest 再 reconcile，确保干净回滚
	if err := a.getAdv().rollout.RestoreSnapshot(a, snapDir); err != nil {
		return err
	}
	_, err := a.applyConfigCore(prevCfg)
	return err
}

func (a *App) handleRolloutAdmin(w http.ResponseWriter, r *http.Request) {
	adv := a.getAdv()
	switch {
	case r.URL.Path == "/api/rollout/status" && r.Method == "GET":
		roll := adv.rollout.Snapshot()
		roll["records"] = adv.rollout.ListRecords(20)
		roll["config"] = map[string]interface{}{
			"enabled":        !a.getConfig().Advanced.RolloutDisabled,
			"canary_percent": a.getConfig().Advanced.RolloutCanaryPercent,
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "rollout": roll})
	case r.URL.Path == "/api/rollout/ack" && r.Method == "POST":
		adv.rollout.mu.Lock()
		s := adv.rollout.active
		adv.rollout.active = nil
		adv.rollout.mu.Unlock()
		if s != nil {
			adv.rollout.updateRecord(s.ID, func(rec *rolloutRecord) {
				rec.Status = "healthy"
				rec.Message = "管理员已确认本次变更稳定，提前结束监控"
			})
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "已确认变更稳定并结束监控"})
	case r.URL.Path == "/api/rollout/rollback" && r.Method == "POST":
		var req struct {
			ID string `json:"id"`
		}
		if err := readBodyJSON(r, &req); err != nil || strings.TrimSpace(req.ID) == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "缺少快照 ID"})
			return
		}
		cleanID := filepath.Base(strings.TrimSpace(req.ID))
		snapDir := filepath.Join(adv.rollout.baseDir, cleanID)
		rawPrev, err := os.ReadFile(filepath.Join(snapDir, "config.json"))
		if err != nil {
			jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "快照不存在或配置不可读: " + err.Error()})
			return
		}
		prevCfg := DefaultConfig()
		if err := json.Unmarshal(rawPrev, prevCfg); err != nil || prevCfg.Normalize() != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "快照配置文件损坏"})
			return
		}
		if err := a.performRollback(prevCfg, snapDir); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		adv.rollout.updateRecord(cleanID, func(rec *rolloutRecord) {
			rec.Status = "manual_rollback"
			rec.Message = "管理员手动一键回滚到此快照"
		})
		a.events.Add(SecurityEvent{
			IP: "127.0.0.1", Category: "rollout", Action: "rollback", Mode: "system",
			RuleMsg: "管理员执行一键快照回滚", Detail: "快照 ID: " + cleanID,
		})
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "已回滚到快照 " + cleanID})
	default:
		jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "not found"})
	}
}
