package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

type RuleMeta struct {
	ID         int
	Msg        string
	Label      string
	CustomName string
	NoLog      bool
}

var (
	ruleCatalog atomic.Pointer[map[int]RuleMeta]

	reRuleID     = regexp.MustCompile(`(?i)\bid:(\d+)`)
	reQuotedStr  = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	reMsgSingle  = regexp.MustCompile(`msg:'((?:[^'\\]|\\.)*)'`)
	reMsgDouble  = regexp.MustCompile(`msg:"((?:[^"\\]|\\.)*)"`)
	reTagSingle  = regexp.MustCompile(`tag:'((?:[^'\\]|\\.)*)'`)
	reTagDouble  = regexp.MustCompile(`tag:"((?:[^"\\]|\\.)*)"`)
	reNoLogAct   = regexp.MustCompile(`(?i)(?:^|,)\s*nolog\s*(?:,|$)`)
	reTotalScore = regexp.MustCompile(`(?i)Total Score:\s*(\d+)`)
	reContLine   = regexp.MustCompile(`\\\s*\r?\n\s*`)

	catalogMu sync.Mutex
)

func loadRuleCatalog(cfg *Config) {
	catalogMu.Lock()
	defer catalogMu.Unlock()

	m := map[int]RuleMeta{}
	if prev := ruleCatalog.Load(); prev != nil {
		for k, v := range *prev {
			m[k] = v
		}
	}

	files := []string{}
	crsSetup := filepath.Join(CRSDir, "crs-setup.conf")
	if _, err := os.Stat(crsSetup); err != nil {
		crsSetup = filepath.Join(CRSDir, "crs-setup.conf.example")
	}
	files = append(files, crsSetup)
	files = append(files, listConfFiles(filepath.Join(CRSDir, "rules"))...)
	files = append(files, listConfFiles(CustomRulesDir)...)

	for _, f := range files {
		parseSecLangInto(readText(f), m, "")
	}
	if cfg != nil {
		for _, p := range cfg.VirtualPatches {
			if p.Enabled && strings.TrimSpace(p.Rule) != "" {
				parseSecLangInto(p.Rule, m, p.Name)
			}
		}
	}
	ruleCatalog.Store(&m)
}

func parseSecLangInto(content string, m map[int]RuleMeta, customName string) {
	if strings.TrimSpace(content) == "" {
		return
	}
	joined := reContLine.ReplaceAllString(content, " ")
	for _, rawLine := range strings.Split(joined, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "SecRule") && !strings.HasPrefix(line, "SecAction") {
			continue
		}
		idm := reRuleID.FindStringSubmatch(line)
		if len(idm) < 2 {
			continue
		}
		id, err := strconv.Atoi(idm[1])
		if err != nil || id <= 0 {
			continue
		}

		quoted := reQuotedStr.FindAllStringSubmatch(line, -1)
		actions := ""
		if len(quoted) > 0 {
			actions = quoted[len(quoted)-1][1]
		}
		noLog := reNoLogAct.MatchString(actions)

		msg := ""
		if mm := reMsgSingle.FindStringSubmatch(actions); len(mm) > 1 {
			msg = strings.ReplaceAll(mm[1], `\'`, `'`)
		} else if mm := reMsgDouble.FindStringSubmatch(actions); len(mm) > 1 {
			msg = mm[1]
		}
		tags := []string{}
		for _, tm := range reTagSingle.FindAllStringSubmatch(actions, -1) {
			if len(tm) > 1 {
				tags = append(tags, tm[1])
			}
		}
		for _, tm := range reTagDouble.FindAllStringSubmatch(actions, -1) {
			if len(tm) > 1 {
				tags = append(tags, tm[1])
			}
		}

		entry := m[id]
		entry.ID = id
		entry.NoLog = noLog
		if msg != "" {
			entry.Msg = msg
		}
		if customName != "" {
			entry.CustomName = customName
		}
		entry.Label = computeRuleLabel(id, tags, entry.Msg, entry.CustomName)
		m[id] = entry
	}
}

func getRuleMeta(id int) (RuleMeta, bool) {
	p := ruleCatalog.Load()
	if p == nil {
		return RuleMeta{ID: id, Label: computeRuleLabel(id, nil, "", "")}, false
	}
	v, ok := (*p)[id]
	if !ok {
		return RuleMeta{ID: id, Label: computeRuleLabel(id, nil, "", "")}, false
	}
	return v, true
}

func isNoiseRuleID(id int) bool {
	if id <= 0 {
		return true
	}
	if id >= 900000 && id <= 919999 {
		return true
	}
	if id%1000 == 13 || id%1000 == 14 {
		return true
	}
	if id == 941010 {
		return true
	}
	if meta, ok := getRuleMeta(id); ok && meta.NoLog {
		return true
	}
	return false
}

func isLoopbackIP(ip string) bool {
	ip = strings.TrimSpace(ip)
	return strings.HasPrefix(ip, "127.") || ip == "::1" || strings.HasPrefix(ip, "::ffff:127.")
}

func computeRuleLabel(id int, tags []string, msg, custom string) string {
	if custom != "" {
		return custom
	}
	joinedTags := strings.ToLower(strings.Join(tags, ","))
	switch {
	case strings.Contains(joinedTags, "attack-sqli"):
		return "SQL 注入"
	case strings.Contains(joinedTags, "attack-xss"):
		return "XSS 跨站脚本"
	case strings.Contains(joinedTags, "attack-lfi"):
		return "LFI 文件包含"
	case strings.Contains(joinedTags, "attack-rfi"):
		return "RFI 远程包含"
	case strings.Contains(joinedTags, "attack-rce"):
		return "RCE 命令执行"
	case strings.Contains(joinedTags, "attack-php"):
		return "PHP 代码注入"
	case strings.Contains(joinedTags, "attack-generic"):
		return "通用攻击探测"
	}
	switch id / 1000 {
	case 901:
		return "CRS 初始化控制"
	case 905:
		return "CRS 通用例外"
	case 911:
		return "HTTP 方法限制"
	case 913:
		return "扫描器探测"
	case 920:
		return "HTTP 协议违规"
	case 921:
		return "HTTP 协议攻击"
	case 922:
		return "Multipart 攻击"
	case 930:
		return "LFI 文件包含"
	case 931:
		return "RFI 远程包含"
	case 932:
		return "RCE 命令执行"
	case 933:
		return "PHP 代码注入"
	case 934:
		return "通用注入攻击"
	case 941:
		return "XSS 跨站脚本"
	case 942:
		return "SQL 注入"
	case 943:
		return "会话固定攻击"
	case 944:
		return "Java 代码注入"
	case 949, 959:
		return "异常评分超限"
	case 950, 951, 952, 953, 954:
		return "敏感数据泄露"
	case 955:
		return "WebShell 探测"
	}
	if id >= 1000000 {
		return "自定义虚拟补丁"
	}
	return "Web 攻击防护"
}

func localizeRuleMsg(id int, msg string) string {
	msg = strings.TrimSpace(msg)
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "inbound anomaly score exceeded") {
		if m := reTotalScore.FindStringSubmatch(msg); len(m) > 1 {
			return fmt.Sprintf("入站异常评分超限（累计评分 %s）", m[1])
		}
		return "入站异常评分超限"
	}
	switch {
	case strings.Contains(lower, "libinjection") && strings.Contains(lower, "sql"):
		return "SQL 注入攻击（libinjection 语义检测）"
	case strings.Contains(lower, "libinjection") && strings.Contains(lower, "xss"):
		return "XSS 跨站脚本攻击（libinjection 检测）"
	case strings.Contains(lower, "os file access"):
		return "敏感系统文件访问尝试"
	case strings.Contains(lower, "mssql code execution"):
		return "MSSQL 代码执行与信息探测注入"
	case strings.Contains(lower, "concatenated basic sql injection"):
		return "SQL 拼接注入与 SQL/LFI 联合攻击"
	case strings.Contains(lower, "sql injection") || strings.Contains(lower, "sql lfi"):
		return "SQL 注入攻击"
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site scripting"):
		return "XSS 跨站脚本攻击"
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "directory traversal"):
		return "目录遍历攻击（路径穿越）"
	case strings.Contains(lower, "local file inclusion"):
		return "本地文件包含攻击（LFI）"
	case strings.Contains(lower, "remote file inclusion"):
		return "远程文件包含攻击（RFI）"
	case strings.Contains(lower, "remote command execution") || strings.Contains(lower, "command injection") || strings.Contains(lower, "os command"):
		return "远程命令执行攻击（RCE）"
	case strings.Contains(lower, "php injection"):
		return "PHP 代码注入攻击"
	case strings.Contains(lower, "session fixation"):
		return "会话固定攻击"
	case strings.Contains(lower, "scanner") || strings.Contains(lower, "automation"):
		return "恶意扫描器/自动化工具探测"
	case strings.Contains(lower, "restricted http") || strings.Contains(lower, "http method"):
		return "HTTP 请求方法受限"
	}
	if msg != "" {
		if meta, ok := getRuleMeta(id); ok && meta.CustomName != "" {
			return meta.CustomName
		}
		if id >= 900000 && id < 1000000 {
			if meta, ok := getRuleMeta(id); ok && meta.Label != "" {
				return meta.Label
			}
			return computeRuleLabel(id, nil, "", "")
		}
		return msg
	}
	meta, _ := getRuleMeta(id)
	if meta.Label != "" {
		return meta.Label
	}
	return computeRuleLabel(id, nil, "", "")
}

func shortRuleMsgFallback(id int) string {
	meta, ok := getRuleMeta(id)
	if ok && meta.Msg != "" {
		return meta.Msg
	}
	if ok && meta.CustomName != "" {
		return meta.CustomName
	}
	return computeRuleLabel(id, nil, "", "")
}
