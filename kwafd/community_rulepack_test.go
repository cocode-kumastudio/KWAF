package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

type communitySamplesFile struct {
	Positive []struct {
		Method      string `json:"method"`
		URI         string `json:"uri"`
		ContentType string `json:"content_type"`
		Body        string `json:"body"`
		ExpectRule  int    `json:"expect_rule"`
	} `json:"positive"`
	Negative []struct {
		Method      string `json:"method"`
		URI         string `json:"uri"`
		ContentType string `json:"content_type"`
		Body        string `json:"body"`
	} `json:"negative"`
}

var packRuleIDRe = regexp.MustCompile(`(?i)\bid\s*:\s*(\d+)`)

func TestCommunityRulepacksSpec(t *testing.T) {
	base := os.Getenv("KWAF_RULEPACK_DIR")
	if base == "" {
		base = filepath.Join("..", "community-rulepacks")
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(absBase)
	if os.IsNotExist(err) {
		t.Skip("community-rulepacks directory not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	foundPacks := 0
	for _, de := range entries {
		if !de.IsDir() || de.Name() == "keys" {
			continue
		}
		packDir := filepath.Join(absBase, de.Name())
		packFile := filepath.Join(packDir, "pack.json")
		samplesFile := filepath.Join(packDir, "samples.json")
		if _, err := os.Stat(packFile); os.IsNotExist(err) {
			continue
		}
		foundPacks++
		t.Run(de.Name(), func(t *testing.T) {
			raw, err := os.ReadFile(packFile)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := parsePlainRuleJSON(raw)
			if err != nil {
				t.Fatalf("pack.json 不符合规则包规范: %v", err)
			}

			sb := strings.Builder{}
			sb.WriteString("SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess Off\nSecAuditEngine Off\nSecDataDir /tmp/\nSecRequestBodyLimit 1048576\n")
			seenIDs := map[int]bool{}
			packRuleIDs := map[int]bool{}
			for i, p := range payload.Patches {
				ids := packRuleIDRe.FindAllStringSubmatch(p.Rule, -1)
				if len(ids) == 0 {
					t.Fatalf("patch #%d (%s) 未声明 id: 规则 ID", i+1, p.Name)
				}
				for _, m := range ids {
					n, _ := strconv.Atoi(m[1])
					if n < 1000000 || n >= 2000000 {
						t.Fatalf("patch %s 规则 ID %d 不在社区包保留段 [1000000, 2000000) 内", p.Name, n)
					}
					if seenIDs[n] {
						t.Fatalf("社区包内规则 ID %d 重复出现在多个补丁中", n)
					}
					seenIDs[n] = true
					packRuleIDs[n] = true
				}
				sb.WriteString("\n")
				sb.WriteString(p.Rule)
				sb.WriteString("\n")
			}

			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(sb.String()))
			if err != nil {
				t.Fatalf("社区包规则在 Coraza 编译失败: %v", err)
			}
			box := &wafBox{waf: waf}

			sraw, err := os.ReadFile(samplesFile)
			if err != nil {
				t.Fatalf("读取 samples.json 失败: %v", err)
			}
			var sf communitySamplesFile
			if err := json.Unmarshal(sraw, &sf); err != nil {
				t.Fatalf("samples.json 解析失败: %v", err)
			}
			if len(sf.Positive) == 0 || len(sf.Negative) < 3 {
				t.Fatalf("样本数量不足：正样本 %d 条（需>=1）、反样本 %d 条（需>=3）", len(sf.Positive), len(sf.Negative))
			}

			covered := map[int]bool{}
			checkReq := func(method, uri, ct, body string) (bool, []int) {
				if method == "" {
					method = "GET"
				}
				if !strings.HasPrefix(uri, "/") {
					uri = "/" + uri
				}
				req := httptest.NewRequest(method, "http://rulepack.test"+uri, bytes.NewBufferString(body))
				req.Host = "rulepack.test"
				req.RemoteAddr = "198.51.100.23:45678"
				if ct != "" {
					req.Header.Set("Content-Type", ct)
				}
				res, err := inspectWithBox(box, req, 1048576)
				if err != nil {
					t.Fatalf("inspect error: %v", err)
				}
				defer res.Close()
				mids := make([]int, 0, len(res.matches))
				for _, m := range res.matches {
					mids = append(mids, m.RuleID)
				}
				return res.interrupted != nil, mids
			}

			for pi, pos := range sf.Positive {
				blocked, mids := checkReq(pos.Method, pos.URI, pos.ContentType, pos.Body)
				if !blocked {
					t.Errorf("正样本 #%d 未被拦截: %s %s", pi+1, pos.Method, pos.URI)
					continue
				}
				if pos.ExpectRule > 0 {
					covered[pos.ExpectRule] = true
					has := false
					for _, id := range mids {
						if id == pos.ExpectRule {
							has = true
							break
						}
					}
					if !has {
						t.Errorf("正样本 #%d 期望命中规则 %d，实际命中 %v", pi+1, pos.ExpectRule, mids)
					}
				}
			}
			for ni, neg := range sf.Negative {
				if blocked, mids := checkReq(neg.Method, neg.URI, neg.ContentType, neg.Body); blocked {
					t.Errorf("反样本 #%d 发生误拦截: %s %s (matched=%v)", ni+1, neg.Method, neg.URI, mids)
				}
			}
			for pid := range packRuleIDs {
				if pid == 1910011 {
					continue // 辅助正文采集规则（pass,nolog）无需单独正样本，其对应主规则已覆盖
				}
				if !covered[pid] {
					t.Errorf("规则 ID %d 没有任何正样本覆盖（请在 samples.json 添加 expect_rule=%d 的攻击样本）", pid, pid)
				}
			}
		})
	}
	if foundPacks == 0 {
		t.Fatal("未在 community-rulepacks 下找到任何包含 pack.json 的规则包目录")
	}
}
