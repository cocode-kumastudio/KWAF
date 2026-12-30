package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	honeyLinkPrefix = "/__kwaf_hp/"
	honeyPassRe     = regexp.MustCompile(`kwafhoney_[0-9a-f]{16}`)
	honeyUserRe     = regexp.MustCompile(`svc_sync_[0-9a-f]{8}`)
	// 最多并发 128 个拖慢连接，防止攻击者借蜜罐泥潭反向耗尽 WAF goroutine
	tarpitSlots = make(chan struct{}, 128)
)

func (a *App) honeyHMAC(msg string) string {
	m := hmac.New(sha256.New, a.getAdv().secret)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

// makeHoneypotLink 生成无状态可验签蜜饵 URL 令牌（24h 有效），服务端无需为海量链接维护内存表
func (a *App) makeHoneypotLink() string {
	rb := make([]byte, 6)
	_, _ = rand.Read(rb)
	randHex := hex.EncodeToString(rb)
	expStr := strconv.FormatInt(time.Now().Add(24*time.Hour).Unix(), 10)
	sig := a.honeyHMAC("hp-link|" + expStr + "|" + randHex)[:20]
	return honeyLinkPrefix + expStr + "." + randHex + "." + sig
}

func (a *App) verifyHoneypotLink(path string) bool {
	if !strings.HasPrefix(path, honeyLinkPrefix) {
		return false
	}
	rest := strings.TrimPrefix(path, honeyLinkPrefix)
	if strings.HasPrefix(rest, "login/") {
		rest = strings.TrimPrefix(rest, "login/")
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp || time.Now().Unix() < exp-25*3600 {
		return false
	}
	want := a.honeyHMAC("hp-link|" + parts[0] + "|" + parts[1])[:20]
	return hmac.Equal([]byte(want), []byte(parts[2]))
}

// honeyCredentials 按 6 小时时间桶 + 域名 确定性派生蜜饵账号密码，无需持久化即可验证
func (a *App) honeyCredentials(host string, bucket int64) (string, string) {
	m := a.honeyHMAC(fmt.Sprintf("hp-cred|%d|%s", bucket, host))
	return "svc_sync_" + m[:8], "kwafhoney_" + m[8:24]
}

func (a *App) isHoneyCredentialInPayload(payload, host string) bool {
	if !strings.Contains(payload, "kwafhoney_") && !strings.Contains(payload, "svc_sync_") {
		return false
	}
	cur := time.Now().Unix() / (6 * 3600)
	users := map[string]bool{}
	passes := map[string]bool{}
	for b := cur - 1; b <= cur+1; b++ {
		u, p := a.honeyCredentials(host, b)
		users[u] = true
		passes[p] = true
	}
	for _, m := range honeyPassRe.FindAllString(payload, 5) {
		if passes[m] {
			return true
		}
	}
	for _, m := range honeyUserRe.FindAllString(payload, 5) {
		if users[m] {
			return true
		}
	}
	return false
}

// injectHoneypotHTML 向 HTML 页面末尾注入人类不可见的蜜饵链接与蜜饵登录表单
func (a *App) injectHoneypotHTML(body []byte, host string) ([]byte, string) {
	link := a.makeHoneypotLink()
	cur := time.Now().Unix() / (6 * 3600)
	user, pass := a.honeyCredentials(host, cur)
	randSuffix := a.honeyHMAC("hp-suffix|" + strconv.FormatInt(time.Now().UnixNano(), 10))[:6]
	loginLink := honeyLinkPrefix + "login/" + strings.TrimPrefix(link, honeyLinkPrefix)

	snippet := fmt.Sprintf(`<div style="display:none;position:absolute;left:-9999px;top:-9999px;width:0;height:0;overflow:hidden" aria-hidden="true" tabindex="-1">
<a href="%s" rel="nofollow">site-archive-%s</a>
<a href="%s" rel="nofollow">backup-config</a>
<form method="post" action="%s"><input type="text" name="username" value="%s" autocomplete="off"><input type="password" name="password" value="%s"><button type="submit">sync</button></form>
</div><!-- internal service endpoint: %s -->`,
		link, randSuffix, loginLink, loginLink, user, pass, link)

	str := string(body)
	idx := strings.LastIndex(strings.ToLower(str), "</body>")
	if idx >= 0 {
		out := str[:idx] + snippet + str[idx:]
		return []byte(out), link
	}
	return append(append([]byte{}, body...), []byte(snippet)...), link
}

// handleHoneypotRequest 处理蜜饵 URL 访问或蜜饵凭证使用；返回 true 表示请求已被拦截/拖慢并终结
func (a *App) handleHoneypotRequest(w http.ResponseWriter, r *http.Request, ip string) bool {
	cfg := a.getConfig()
	bcfg := cfg.Advanced
	if !bcfg.HoneypotEnabled || !inCanary(ip, bcfg.RolloutCanaryPercent) {
		return false
	}

	// 已通过双向 DNS 核验的搜索引擎蜘蛛跳过蜜饵（防止爬虫误踩隐形链接导致收录下降）
	if ok, _ := a.shouldBypassSpiderProtection(ip, r.UserAgent()); ok {
		return false
	}

	path := r.URL.Path
	isHPLink := strings.HasPrefix(path, honeyLinkPrefix) && a.verifyHoneypotLink(path)

	// 非蜜罐路径：检查请求参数/正文是否携带我们投放过的蜜饵凭证（被爬虫抓走后拿去撞库或外发）
	hpCredHit := false
	if !isHPLink && (r.Method == http.MethodPost || strings.Contains(r.URL.RawQuery, "kwafhoney_") || strings.Contains(r.URL.RawQuery, "svc_sync_")) {
		var payload string
		if strings.Contains(r.URL.RawQuery, "kwafhoney_") || strings.Contains(r.URL.RawQuery, "svc_sync_") {
			payload = r.URL.RawQuery
		}
		if r.Body != nil && r.Method == http.MethodPost {
			ct := strings.ToLower(r.Header.Get("Content-Type"))
			if strings.Contains(ct, "application/x-www-form-urlencoded") || strings.Contains(ct, "application/json") || strings.Contains(ct, "multipart/form-data") {
				if getRequestBodyCache(r) != nil {
					// 必须走共享前缀缓存读取，否则会绕过 TeeReader 耗尽底层网络流，
					// 导致后续 CRS 拿不到 POST 正文且回源时 Body 被重置为空触发 502
					b, _, _ := ensureBodyPrefix(r, 256*1024)
					payload += "\n" + string(b)
				} else {
					orig := r.Body
					b, _ := io.ReadAll(io.LimitReader(orig, 256*1024))
					r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), orig))
					payload += "\n" + string(b)
				}
			}
		}
		if payload != "" && a.isHoneyCredentialInPayload(payload, hostOnly(r.Host)) {
			hpCredHit = true
		}
	}

	if !isHPLink && !hpCredHit {
		return false
	}

	site := cfg.FindSite(r.Host)
	observe := site != nil && site.Mode == "observe"
	ruleMsg := "蜜罐陷阱链接访问（非人类交互行为）"
	cat := "honeypot"
	detail := fmt.Sprintf("访问蜜饵路径 %s，UA=%s", path, r.UserAgent())
	if hpCredHit && !isHPLink {
		cat = "honey_cred"
		ruleMsg = "蜜饵凭证被调用（诱饵凭证泄露/撞库告警）"
		detail = "请求中携带了 KWAF 注入的虚拟账号/密码凭证，真实用户不可能获知该凭证"
	}

	if observe {
		a.events.Add(SecurityEvent{
			IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
			Category: cat, Action: "observe", Mode: "observe",
			RuleMsg: ruleMsg + "（观察模式）", UserAgent: r.UserAgent(), Detail: detail,
		})
		// 观察模式下返回普通 404，不暴露 KWAF 拦截特征
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(404)
		_, _ = w.Write([]byte("<html><body><h1>404 Not Found</h1></body></html>"))
		return true
	}

	a.addBan(ip, bcfg.HoneypotBanSec, ruleMsg, cat)
	a.events.Add(SecurityEvent{
		IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
		Category: cat, Action: "ban", Mode: siteModeStr(site),
		RuleMsg: ruleMsg, UserAgent: r.UserAgent(),
		Detail: detail + fmt.Sprintf("；封禁 %d 秒", bcfg.HoneypotBanSec),
	})

	// 泥潭模式：缓慢滴漏响应字节拖住扫描器连接；并发上限满则立即 403
	if bcfg.HoneypotTarpit && len(tarpitSlots) < cap(tarpitSlots) {
		select {
		case tarpitSlots <- struct{}{}:
			defer func() { <-tarpitSlots }()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(200)
			fl, ok := w.(http.Flusher)
			chunk := make([]byte, 32)
			for i := range chunk {
				chunk[i] = ' '
			}
			copy(chunk[:8], []byte("<html>  "))
			for sent := 0; sent < 4096; sent += len(chunk) {
				if r.Context().Err() != nil {
					break
				}
				_, _ = w.Write(chunk)
				if ok {
					fl.Flush()
				}
				select {
				case <-time.After(350 * time.Millisecond):
				case <-r.Context().Done():
					return true
				}
			}
			return true
		default:
		}
	}
	writeWAFBlock(w, 403, ip, r.Host, r.RequestURI, 0, "您的访问触发了安全蜜罐防护，IP 已被临时封禁", bcfg.HoneypotBanSec)
	return true
}

func siteModeStr(s *SiteConfig) string {
	if s == nil {
		return "block"
	}
	return s.Mode
}

// shouldInjectHoneypot 判断响应是否适合注入蜜饵（HTML、200、非缓存强约束、非管理接口路径）
func shouldInjectHoneypot(status int, contentType, path string) bool {
	if status != http.StatusOK || !strings.Contains(strings.ToLower(contentType), "text/html") {
		return false
	}
	return !strings.HasPrefix(path, honeyLinkPrefix)
}
