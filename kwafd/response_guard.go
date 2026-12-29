package main

import (
	"regexp"
	"strings"
)

type responseSignature struct {
	Code    string
	Label   string
	Pattern *regexp.Regexp
}

var responseLeakSignatures = []responseSignature{
	{"sql_error", "SQL 报错信息泄露（暴露数据库结构与语句）", regexp.MustCompile(`(?i)(SQL syntax.{0,80}MySQL|Warning:\s*(?:mysql|mysqli|pg)_query|valid MySQL result|MySqlException|PDOException|SQLSTATE\[\w+\]|ORA-\d{5}|Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|Incorrect syntax near|SQLite3::SQLException|pg_query\(\))`)},
	{"stack_trace", "服务端调试堆栈/PHP 致命错误泄露", regexp.MustCompile(`(?i)(<b>Fatal error</b>\s*:|PHP Fatal error:\s*Uncaught|Stack trace:\s*#0\s|Fatal error: Uncaught)`)},
	{"phpinfo", "phpinfo() 环境敏感信息页面泄露", regexp.MustCompile(`(?i)(<title>phpinfo\(\)</title>|phpinfo\(\)\s*</title>|PHP Version\s*</h1>.{0,200}System\s*</tr>)`)},
	{"git_config_leak", ".git/config 版本库配置泄露", regexp.MustCompile(`(?m)^\[core\]\s*\r?\n\s*repositoryformatversion\s*=`)},
	{"env_secret_leak", ".env 环境密钥泄露", regexp.MustCompile(`(?m)(APP_KEY=base64:[A-Za-z0-9+/=]{16,}|AWS_SECRET_ACCESS_KEY=[A-Za-z0-9/+=]{16,}|DB_PASSWORD=\S{4,})`)},
}

var (
	idCardRe   = regexp.MustCompile(`\b[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)
	phoneNumRe = regexp.MustCompile(`\b1[3-9]\d{9}\b`)
)

func validMainlandID(s string) bool {
	if len(s) != 18 {
		return false
	}
	weights := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	codes := "10X98765432"
	sum := 0
	for i := 0; i < 17; i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
		sum += int(c-'0') * weights[i]
	}
	check := s[17]
	if check == 'x' {
		check = 'X'
	}
	return byte(codes[sum%11]) == check
}

func isTextLikeContentType(ct string) bool {
	l := strings.ToLower(ct)
	return strings.Contains(l, "text/html") || strings.Contains(l, "text/plain") ||
		strings.Contains(l, "application/json") || strings.Contains(l, "application/xml") ||
		strings.Contains(l, "text/xml") || strings.Contains(l, "application/javascript")
}

// processResponseGuard 检测响应敏感信息：block=false 时精确脱敏，block=true 时直接拦截响应
func processResponseGuard(body []byte, blockMode bool) (out []byte, triggered []string, detail string) {
	out = body
	for _, sig := range responseLeakSignatures {
		loc := sig.Pattern.FindIndex(out)
		if loc == nil {
			continue
		}
		triggered = append(triggered, sig.Label)
		if blockMode {
			return nil, triggered, sig.Code
		}
		// 脱敏模式：对 .env 保留键名仅掩码值；其余错误片段掩码为 [KWAF-MASKED]
		out = sig.Pattern.ReplaceAllFunc(out, func(m []byte) []byte {
			s := string(m)
			if eq := strings.Index(s, "="); eq > 0 && !strings.Contains(s, " ") {
				return []byte(s[:eq+1] + "***KWAF-MASKED***")
			}
			return []byte("[KWAF-MASKED-敏感信息]")
		})
	}

	// 身份证与手机号仅在批量出现时判定为接口泄露（阈值防误伤博客示例）
	ids := idCardRe.FindAllString(string(out), 30)
	validIDs := 0
	for _, id := range ids {
		if validMainlandID(id) {
			validIDs++
		}
	}
	if validIDs >= 3 {
		triggered = append(triggered, "批量身份证号泄露")
		if blockMode {
			return nil, triggered, "pii_idcard"
		}
		out = []byte(idCardRe.ReplaceAllStringFunc(string(out), func(s string) string {
			if validMainlandID(s) {
				return s[:3] + "***********" + s[14:]
			}
			return s
		}))
	}
	phones := phoneNumRe.FindAllString(string(out), 50)
	if len(phones) >= 10 {
		triggered = append(triggered, "批量手机号泄露")
		if blockMode {
			return nil, triggered, "pii_phone"
		}
		out = []byte(phoneNumRe.ReplaceAllStringFunc(string(out), func(s string) string {
			return s[:3] + "****" + s[7:]
		}))
	}
	return
}
