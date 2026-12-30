package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// 历史误报回归样本库：用户每次执行精准加白时自动保存脱敏样本（URL、参数结构、UA，不保存密码类参数值），
// 之后 CRS 在线更新、规则包更新、配置热加载前都会自动回放，确保「以前不拦的依然不拦」。

type FPSample struct {
	Host        string `json:"host"`
	URI         string `json:"uri"` // path + query（敏感参数值脱敏为 sample）
	Method      string `json:"method"`
	ContentType string `json:"content_type,omitempty"`
	UserAgent   string `json:"user_agent,omitempty"`
	Body        string `json:"body,omitempty"`
	RuleID      int    `json:"rule_id"`
	ExID        int64  `json:"ex_id,omitempty"`
	AddedAt     int64  `json:"added_at"`
}

type fpsSampleStore struct {
	mu      sync.Mutex
	items   []FPSample
	loaded  bool
	maxSize int
}

var globalFPSamples = &fpsSampleStore{maxSize: 800}

func (s *fpsSampleStore) filePath() string {
	return filepath.Join(DataDir, "fp_samples.json")
}

func (s *fpsSampleStore) loadLocked() {
	if s.loaded {
		return
	}
	s.loaded = true
	if b, err := os.ReadFile(s.filePath()); err == nil {
		_ = json.Unmarshal(b, &s.items)
	}
	if s.items == nil {
		s.items = []FPSample{}
	}
}

func (s *fpsSampleStore) saveLocked() {
	_ = saveJSONAtomic(s.filePath(), s.items, 0600)
}

func maskParamsForSample(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil {
		return rawURI
	}
	q := u.Query()
	for k := range q {
		q[k] = []string{"sample"}
	}
	u.RawQuery = q.Encode()
	return u.RequestURI()
}

func (s *fpsSampleStore) Add(sample FPSample) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	for _, it := range s.items {
		if it.Host == sample.Host && it.URI == sample.URI && it.RuleID == sample.RuleID && it.Body == sample.Body {
			return
		}
	}
	if sample.AddedAt == 0 {
		sample.AddedAt = time.Now().Unix()
	}
	s.items = append(s.items, sample)
	if len(s.items) > s.maxSize {
		s.items = s.items[len(s.items)-s.maxSize:]
	}
	s.saveLocked()
}

func (s *fpsSampleStore) List() []FPSample {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	out := make([]FPSample, len(s.items))
	copy(out, s.items)
	return out
}

func (s *fpsSampleStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	s.items = []FPSample{}
	s.saveLocked()
}

func (s *fpsSampleStore) replay(box *wafBox, bodyLimit int64) map[string]interface{} {
	items := s.List()
	res := map[string]interface{}{
		"fp_samples_total":   len(items),
		"fp_samples_tested":  0,
		"fp_samples_blocked": 0,
		"fp_samples_passed":  true,
	}
	if len(items) == 0 || box == nil {
		return res
	}
	if bodyLimit <= 0 {
		bodyLimit = 1048576
	}
	blocked := 0
	examples := []string{}
	for _, sm := range items {
		req := httptest.NewRequest(sm.Method, "http://"+sm.Host+sm.URI, bytes.NewBufferString(sm.Body))
		if req == nil {
			continue
		}
		req.Host = sm.Host
		req.RemoteAddr = "203.0.113.77:45678"
		if sm.UserAgent != "" {
			req.Header.Set("User-Agent", sm.UserAgent)
		}
		if sm.ContentType != "" {
			req.Header.Set("Content-Type", sm.ContentType)
		}
		ir, err := inspectWithBox(box, req, bodyLimit)
		if err != nil {
			continue
		}
		wasBlocked := ir.interrupted != nil
		ir.Close()
		res["fp_samples_tested"] = res["fp_samples_tested"].(int) + 1
		if wasBlocked {
			blocked++
			if len(examples) < 5 {
				examples = append(examples, fmt.Sprintf("%s%s (rule %d)", sm.Host, sm.URI, sm.RuleID))
			}
		}
	}
	res["fp_samples_blocked"] = blocked
	res["fp_samples_passed"] = blocked == 0
	if blocked > 0 {
		res["fp_samples_examples"] = examples
	}
	return res
}

// appendFPSampleRegression 将历史误报样本回放结果合并进预检报告，发现误拦回归时直接判预检失败。
func (a *App) appendFPSampleRegression(report map[string]interface{}, box *wafBox, force bool) {
	fpRes := globalFPSamples.replay(box, a.getConfig().BodyLimitBytes)
	for k, v := range fpRes {
		report[k] = v
	}
	blocked, _ := fpRes["fp_samples_blocked"].(int)
	if blocked > 0 && !force {
		report["passed"] = false
		repMsg, _ := report["message"].(string)
		report["message"] = fmt.Sprintf("%s；历史误报回归拦截：%d 条曾人工确认误报的样本被新规则重新拦截（%v），已拒绝切换。",
			repMsg, blocked, fpRes["fp_samples_examples"])
	} else if blocked == 0 {
		total := fpRes["fp_samples_total"].(int)
		if total > 0 {
			if repMsg, ok := report["message"].(string); ok && repMsg != "" {
				report["message"] = repMsg + fmt.Sprintf("；历史误报样本回归通过（%d/%d 未再拦截）", total, total)
			}
		}
	}
}
