package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type clientTLSFP struct {
	RemoteAddr  string    `json:"remote_addr,omitempty"`
	JA3         string    `json:"ja3"`
	JA3Hash     string    `json:"ja3_hash"`
	JA4         string    `json:"ja4"`
	CipherCount int       `json:"cipher_count"`
	ExtCount    int       `json:"ext_count"`
	HasGREASE   bool      `json:"has_grease"`
	MaxVersion  uint16    `json:"max_version"`
	LastSeen    time.Time `json:"last_seen"`
}

func isGREASEValue(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && byte(v>>8) == byte(v)
}

type parsedClientHello struct {
	legacyVersion uint16
	ciphers       []uint16
	extensions    []uint16
	curves        []uint16
	points        []uint8
	sigAlgs       []uint16
	versions      []uint16
	alpn          string
	hasSNI        bool
}

func parseClientHelloPayload(data []byte) (*parsedClientHello, bool) {
	// data 为 TLS record payload（Handshake: type 1 + 3字节长度 + body）
	if len(data) < 4 || data[0] != 1 {
		return nil, false
	}
	hsLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	body := data[4:]
	if hsLen < 34 || len(body) < hsLen {
		return nil, false
	}
	b := body[:hsLen]
	p := &parsedClientHello{legacyVersion: uint16(b[0])<<8 | uint16(b[1])}
	idx := 2 + 32 // version + random
	if idx >= len(b) {
		return nil, false
	}
	sidLen := int(b[idx])
	idx += 1 + sidLen
	if idx+2 > len(b) {
		return nil, false
	}
	csLen := int(b[idx])<<8 | int(b[idx+1])
	idx += 2
	if csLen%2 != 0 || idx+csLen > len(b) {
		return nil, false
	}
	for i := 0; i < csLen; i += 2 {
		p.ciphers = append(p.ciphers, uint16(b[idx+i])<<8|uint16(b[idx+i+1]))
	}
	idx += csLen
	if idx >= len(b) {
		return p, true // 无压缩与扩展字段
	}
	compLen := int(b[idx])
	idx += 1 + compLen
	if idx == len(b) {
		return p, true
	}
	if idx+2 > len(b) {
		return nil, false
	}
	extTotal := int(b[idx])<<8 | int(b[idx+1])
	idx += 2
	if idx+extTotal > len(b) {
		return nil, false
	}
	end := idx + extTotal
	for idx+4 <= end {
		et := uint16(b[idx])<<8 | uint16(b[idx+1])
		el := int(b[idx+2])<<8 | int(b[idx+3])
		idx += 4
		if idx+el > end {
			break
		}
		ed := b[idx : idx+el]
		idx += el
		p.extensions = append(p.extensions, et)
		switch et {
		case 0: // server_name (SNI)
			p.hasSNI = true
		case 10: // supported_groups
			if len(ed) >= 2 {
				l := int(ed[0])<<8 | int(ed[1])
				for i := 0; i+2 <= len(ed)-2 && i < l; i += 2 {
					p.curves = append(p.curves, uint16(ed[2+i])<<8|uint16(ed[3+i]))
				}
			}
		case 11: // ec_point_formats
			if len(ed) >= 1 {
				l := int(ed[0])
				if len(ed)-1 >= l {
					p.points = append(p.points, ed[1:1+l]...)
				}
			}
		case 13: // signature_algorithms
			if len(ed) >= 2 {
				l := int(ed[0])<<8 | int(ed[1])
				for i := 0; i+2 <= len(ed)-2 && i < l; i += 2 {
					p.sigAlgs = append(p.sigAlgs, uint16(ed[2+i])<<8|uint16(ed[3+i]))
				}
			}
		case 16: // ALPN
			if len(ed) >= 3 {
				l := int(ed[2])
				if len(ed) >= 3+l {
					p.alpn = string(ed[3 : 3+l])
				}
			}
		case 43: // supported_versions
			if len(ed) >= 1 {
				l := int(ed[0])
				for i := 0; i+2 <= len(ed)-1 && i < l; i += 2 {
					p.versions = append(p.versions, uint16(ed[1+i])<<8|uint16(ed[2+i]))
				}
			}
		}
	}
	return p, true
}

func computeJA3JA4(p *parsedClientHello) (ja3, ja4, ja3Hash string, hasGREASE bool, nonGreaseCiphers, nonGreaseExts int, maxVer uint16) {
	var greaseCipher uint16
	for _, c := range p.ciphers {
		if isGREASEValue(c) {
			hasGREASE = true
			greaseCipher = c
			continue
		}
		nonGreaseCiphers++
	}
	_ = greaseCipher
	for _, e := range p.extensions {
		if isGREASEValue(e) {
			hasGREASE = true
			continue
		}
		nonGreaseExts++
	}
	// JA3: Version,Ciphers-...,Extensions-...,Curves-...,Points-...
	joinHex16 := func(vals []uint16, filterGREASE bool) string {
		parts := make([]string, 0, len(vals))
		for _, v := range vals {
			if filterGREASE && isGREASEValue(v) {
				continue
			}
			parts = append(parts, strconv.Itoa(int(v)))
		}
		return strings.Join(parts, "-")
	}
	joinDec8 := func(vals []uint8) string {
		parts := make([]string, 0, len(vals))
		for _, v := range vals {
			parts = append(parts, strconv.Itoa(int(v)))
		}
		return strings.Join(parts, "-")
	}
	ja3 = strings.Join([]string{
		strconv.Itoa(int(p.legacyVersion)),
		joinHex16(p.ciphers, true),
		joinHex16(p.extensions, true),
		joinHex16(p.curves, true),
		joinDec8(p.points),
	}, ",")
	jh := sha256.Sum256([]byte(ja3))
	ja3Hash = hex.EncodeToString(jh[:])

	// JA4
	maxVer = p.legacyVersion
	for _, v := range p.versions {
		if !isGREASEValue(v) && v > maxVer {
			maxVer = v
		}
	}
	verStr := "00"
	switch maxVer {
	case 0x0304:
		verStr = "13"
	case 0x0303:
		verStr = "12"
	case 0x0302:
		verStr = "11"
	case 0x0301:
		verStr = "10"
	case 0x0300:
		verStr = "s3"
	case 0x0002:
		verStr = "s2"
	default:
		verStr = fmt.Sprintf("%02d", maxVer&0xff)
	}
	sniFlag := "i"
	if p.hasSNI {
		sniFlag = "d"
	}
	alpnStr := "00"
	if p.alpn != "" {
		if len(p.alpn) == 1 {
			alpnStr = string(p.alpn[0]) + string(p.alpn[0])
		} else {
			alpnStr = string(p.alpn[0]) + string(p.alpn[len(p.alpn)-1])
		}
	}
	cc := nonGreaseCiphers
	if cc > 99 {
		cc = 99
	}
	ec := nonGreaseExts
	if ec > 99 {
		ec = 99
	}
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", verStr, sniFlag, cc, ec, alpnStr)

	hex4 := func(vals []uint16) []string {
		out := make([]string, 0, len(vals))
		for _, v := range vals {
			out = append(out, fmt.Sprintf("%04x", v))
		}
		return out
	}
	cipherHex := []string{}
	for _, c := range p.ciphers {
		if !isGREASEValue(c) {
			cipherHex = append(cipherHex, fmt.Sprintf("%04x", c))
		}
	}
	// JA4_b: 排序后的密码套件 sha256 前 12 位
	sortStrings(cipherHex)
	ch := sha256.Sum256([]byte(strings.Join(cipherHex, ",")))
	_ = hex4

	// JA4_c: 排除 SNI(0) 与 ALPN(16) 后的扩展排序 sha256 前12位 + "_" + 原始顺序签名算法
	extHex := []string{}
	for _, e := range p.extensions {
		if isGREASEValue(e) || e == 0 || e == 16 {
			continue
		}
		extHex = append(extHex, fmt.Sprintf("%04x", e))
	}
	sortStrings(extHex)
	sigDec := []string{}
	for _, s := range p.sigAlgs {
		sigDec = append(sigDec, fmt.Sprintf("%04x", s))
	}
	extInput := strings.Join(extHex, ",")
	if len(sigDec) > 0 {
		extInput += "_" + strings.Join(sigDec, ",")
	}
	eh := sha256.Sum256([]byte(extInput))
	ja4 = fmt.Sprintf("%s_%s_%s", ja4a, hex.EncodeToString(ch[:])[:12], hex.EncodeToString(eh[:])[:12])
	return
}

func sortStrings(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

type tlsFPStore struct {
	mu sync.Mutex
	m  map[string]*clientTLSFP
}

func newTLSFPStore() *tlsFPStore { return &tlsFPStore{m: map[string]*clientTLSFP{}} }

func (s *tlsFPStore) Put(remoteAddr string, fp *clientTLSFP) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.m) > 60000 {
		cut := time.Now().Add(-5 * time.Minute)
		for k, v := range s.m {
			if v.LastSeen.Before(cut) {
				delete(s.m, k)
			}
		}
	}
	fpCopy := *fp
	fpCopy.RemoteAddr = remoteAddr
	fpCopy.LastSeen = time.Now()
	s.m[remoteAddr] = &fpCopy
}

func (s *tlsFPStore) Get(remoteAddr string) *clientTLSFP {
	s.mu.Lock()
	defer s.mu.Unlock()
	fp := s.m[remoteAddr]
	if fp != nil && time.Since(fp.LastSeen) > 10*time.Minute {
		delete(s.m, remoteAddr)
		return nil
	}
	return fp
}

// Query 支持按精确 ip:port 或仅按来源 IP（取最近一条）查询客户端 TLS 指纹
func (s *tlsFPStore) Query(q string) *clientTLSFP {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	if fp, ok := s.m[q]; ok {
		if fp.LastSeen.Before(cut) {
			delete(s.m, q)
			return nil
		}
		cp := *fp
		return &cp
	}
	var best *clientTLSFP
	for k, fp := range s.m {
		if fp.LastSeen.Before(cut) {
			continue
		}
		host, _, err := net.SplitHostPort(k)
		if err != nil {
			host = k
		}
		if host == q || k == q {
			if best == nil || fp.LastSeen.After(best.LastSeen) {
				best = fp
			}
		}
	}
	if best == nil {
		return nil
	}
	cp := *best
	return &cp
}

// Recent 返回最近活跃的 N 条 TLS 指纹记录（按 LastSeen 倒序）
func (s *tlsFPStore) Recent(limit int) []*clientTLSFP {
	if limit <= 0 {
		limit = 50
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	out := make([]*clientTLSFP, 0, limit)
	for k, fp := range s.m {
		if fp.LastSeen.Before(cut) {
			continue
		}
		cp := *fp
		if cp.RemoteAddr == "" {
			cp.RemoteAddr = k
		}
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *tlsFPStore) Cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	for k, v := range s.m {
		if v.LastSeen.Before(cut) {
			delete(s.m, k)
		}
	}
}

// peekConn 无损预读首个 TLS 记录，解析原始 ClientHello 后照常交给 tls.Server 消费
type peekConn struct {
	net.Conn
	mu    sync.Mutex
	buf   []byte
	done  bool
	store *tlsFPStore
}

func (c *peekConn) peek() {
	c.done = true
	_ = c.Conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer c.Conn.SetReadDeadline(time.Time{})
	var acc []byte
	tmp := make([]byte, 8192)
	for {
		n, err := c.Conn.Read(tmp)
		if n > 0 {
			acc = append(acc, tmp[:n]...)
		}
		need := 0
		if len(acc) >= 5 && acc[0] == 22 {
			need = 5 + int(acc[3])<<8 + int(acc[4])
			if len(acc) >= need || len(acc) > 24576 {
				break
			}
		} else {
			// 非 TLS 记录（如明文 HTTP 或非标准客户端），直接交回处理
			break
		}
		if err != nil || len(acc) > 24576 {
			break
		}
	}
	c.buf = acc
	if len(acc) < 43 || acc[0] != 22 {
		return
	}
	recLen := 5 + int(acc[3])<<8 + int(acc[4])
	if recLen > len(acc) {
		recLen = len(acc)
	}
	p, ok := parseClientHelloPayload(acc[5:recLen])
	if !ok {
		return
	}
	ja3, ja4, ja3h, hasGrease, cc, ec, mv := computeJA3JA4(p)
	c.store.Put(c.RemoteAddr().String(), &clientTLSFP{
		JA3: ja3, JA3Hash: ja3h, JA4: ja4, CipherCount: cc, ExtCount: ec,
		HasGREASE: hasGrease, MaxVersion: mv, LastSeen: time.Now(),
	})
}

func (c *peekConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if !c.done {
		c.peek()
	}
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

type fingerprintListener struct {
	net.Listener
	store *tlsFPStore
}

func (l *fingerprintListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &peekConn{Conn: c, store: l.store}, nil
}

// ---------- PoW 挑战与签名 Cookie ----------

func (a *App) loadOrCreateSecret() []byte {
	p := dataFilePath("secret.key")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b[:32]
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	_ = os.MkdirAll(filepath.Dir(p), 0750)
	_ = os.WriteFile(p, b, 0600)
	return b
}

func (a *App) signHMAC(parts ...string) string {
	key := a.getAdv().secret
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(m.Sum(nil))
}

func hexPrefixZero(hexStr string, zeros int) bool {
	// difficulty 为前导 0 hex 字符个数（4 = 65536 次期望哈希）
	if zeros <= 0 {
		return true
	}
	if len(hexStr) < zeros {
		return false
	}
	return strings.TrimLeft(hexStr[:zeros], "0") == ""
}

func makePOWNonce(a *App, ip string, difficulty int) string {
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	nonce := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10) + "." + hex.EncodeToString(raw) + "." + strconv.Itoa(difficulty)
	sig := a.signHMAC("nonce", nonce, ip)
	return nonce + "." + sig[:24]
}

func verifyPOWNonce(a *App, token, ip string) (int, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return 0, false
	}
	nonce := strings.Join(parts[:3], ".")
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return 0, false
	}
	diff, err := strconv.Atoi(parts[2])
	if err != nil || diff < 2 || diff > 6 {
		return 0, false
	}
	if !hmac.Equal([]byte(a.signHMAC("nonce", nonce, ip)[:24]), []byte(parts[3])) {
		return 0, false
	}
	return diff, true
}

func makeBotCookie(a *App, ip string) (string, int) {
	exp := time.Now().Add(30 * time.Minute).Unix()
	expStr := strconv.FormatInt(exp, 10)
	sig := a.signHMAC("botpass", expStr, ip)[:32]
	return expStr + "." + sig, int(exp)
}

func validBotCookie(a *App, val, ip string) bool {
	parts := strings.Split(val, ".")
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	want := a.signHMAC("botpass", parts[0], ip)[:32]
	return hmac.Equal([]byte(want), []byte(parts[1]))
}

var powStaticExts = []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".txt", ".xml", ".json"}

func shouldBypassPoWPath(path string) bool {
	lp := strings.ToLower(path)
	for _, ext := range powStaticExts {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

func looksBrowserUA(ua string) bool {
	l := strings.ToLower(ua)
	for _, k := range []string{"mozilla/", "chrome/", "firefox/", "safari/", "edg/", "mobile"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

func suspiciousBrowserTLS(ua string, fp *clientTLSFP) string {
	if fp == nil || !looksBrowserUA(ua) {
		return ""
	}
	if !fp.HasGREASE {
		return "UA 声称现代浏览器，但 TLS ClientHello 未发送 GREASE 扩展（典型脚本/爬虫伪造特征）"
	}
	if fp.CipherCount < 8 {
		return fmt.Sprintf("TLS 密码套件数量异常偏少（%d），与现代浏览器指纹不符", fp.CipherCount)
	}
	return ""
}

// handleBotGuard 返回 true 表示已直接完成响应（挑战页、校验响应或拦截）
func (a *App) handleBotGuard(w http.ResponseWriter, r *http.Request, ip, ua string) bool {
	adv := a.getAdv()
	bcfg := a.getConfig().Advanced

	// PoW 答案校验端点（同源请求，用原始来源 IP 绑定）
	if r.URL.Path == "/__kwaf_pow_verify" {
		nonce := r.URL.Query().Get("nonce")
		ans := strings.TrimSpace(r.URL.Query().Get("ans"))
		diff, ok := verifyPOWNonce(a, nonce, ip)
		if ok {
			h := sha256.Sum256([]byte(nonce + ":" + ans))
			ok = hexPrefixZero(hex.EncodeToString(h[:]), diff)
		}
		if !ok {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: "/__kwaf_pow_verify",
				Category: "botguard", Action: "reject", Mode: bcfg.BotGuardMode,
				RuleMsg: "PoW 工作量证明校验失败或答案错误", UserAgent: ua,
			})
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "invalid proof"})
			return true
		}
		val, exp := makeBotCookie(a, ip)
		http.SetCookie(w, &http.Cookie{
			Name: "__kwaf_pw", Value: val, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: time.Unix(int64(exp), 0),
		})
		jsonResponse(w, 200, map[string]interface{}{"ok": true})
		return true
	}

	if !bcfg.BotGuardEnabled || !inCanary(ip, bcfg.RolloutCanaryPercent) {
		return false
	}

	// 已通过反向 DNS + 正向解析双向核验的搜索引擎蜘蛛直接放行，不参与 PoW 挑战或可疑 TLS 拦截
	if ok, _ := a.shouldBypassSpiderProtection(ip, ua); ok {
		return false
	}

	fp := adv.fps.Get(r.RemoteAddr)
	badTLSReason := suspiciousBrowserTLS(ua, fp)
	if badTLSReason != "" {
		if bcfg.BotGuardBlockBadTLS {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "botguard", Action: "403", Mode: "block",
				RuleMsg: "TLS 指纹与浏览器 UA 不一致拦截", UserAgent: ua, Detail: badTLSReason,
			})
			writeWAFBlock(w, 403, ip, r.Host, r.RequestURI, 0, "客户端 TLS 特征异常，已被安全策略拦截", 0)
			return true
		}
		// 默认进入 PoW 挑战（由 challenge 逻辑处理）
	}

	// 已有合法通行 Cookie 则放行
	if c, err := r.Cookie("__kwaf_pw"); err == nil && validBotCookie(a, c.Value, ip) {
		return false
	}

	// 观察模式：仅记录指纹可疑行为
	if bcfg.BotGuardMode == "observe" {
		if badTLSReason != "" {
			a.events.Add(SecurityEvent{
				IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
				Category: "botguard", Action: "observe", Mode: "observe",
				RuleMsg: "TLS 指纹可疑（观察模式）", UserAgent: ua, Detail: badTLSReason,
			})
		}
		return false
	}

	// challenge 模式：仅对浏览器导航请求下发挑战，静态资源与 API 不受影响
	accept := r.Header.Get("Accept")
	if r.Method != http.MethodGet || shouldBypassPoWPath(r.URL.Path) {
		return false
	}
	if accept != "" && !strings.Contains(accept, "text/html") && !strings.Contains(accept, "*/*") {
		return false
	}

	nonce := makePOWNonce(a, ip, bcfg.BotGuardDifficulty)
	diff := bcfg.BotGuardDifficulty
	a.events.Add(SecurityEvent{
		IP: ip, Host: hostOnly(r.Host), Method: r.Method, URI: maskURI(r.RequestURI),
		Category: "botguard", Action: "challenge", Mode: "challenge",
		RuleMsg: "下发 PoW 无感反爬挑战", UserAgent: ua,
		Detail: powFPDetail(fp, badTLSReason),
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(renderPoWPage(nonce, diff)))
	return true
}

func powFPDetail(fp *clientTLSFP, badTLS string) string {
	if fp == nil {
		return badTLS
	}
	s := fmt.Sprintf("JA4=%s JA3=%s GREASE=%v Ciphers=%d", fp.JA4, fp.JA3Hash[:12], fp.HasGREASE, fp.CipherCount)
	if badTLS != "" {
		s += " | " + badTLS
	}
	return s
}

// renderPoWPage 内嵌纯 JS SHA-256 求解器，无需外网脚本资源，主流现代浏览器秒解
func renderPoWPage(nonce string, diff int) string {
	const tpl = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>安全验证中</title></head>
<body style="font-family:-apple-system,BlinkMacSystemFont,'PingFang SC',sans-serif;background:#f5f7fa;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
<div style="background:#fff;border-radius:12px;padding:36px 44px;box-shadow:0 8px 30px rgba(0,0,0,.06);text-align:center;max-width:420px">
<div style="font-size:15px;font-weight:600;color:#1f2937">正在进行安全环境校验</div>
<div id="st" style="font-size:13px;color:#6b7280;margin-top:10px">浏览器工作量证明计算中，请稍候…</div>
</div>
<script>
function sha256(input){
function rr(v,n){return (v>>>n)|(v<<(32-n));}
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0xfc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x6ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
var utf=unescape(encodeURIComponent(input)),bytes=[];
for(var i=0;i<utf.length;i++)bytes.push(utf.charCodeAt(i)&255);
var hi=Math.floor(utf.length*8/4294967296),lo=(utf.length*8)>>>0;
bytes.push(128);while(bytes.length%64!==56)bytes.push(0);
for(var s=3;s>=0;s--)bytes.push((hi>>>(s*8))&255);
for(var s=3;s>=0;s--)bytes.push((lo>>>(s*8))&255);
for(var b=0;b<bytes.length;b+=64){
var w=new Array(64);
for(var i=0;i<16;i++)w[i]=((bytes[b+i*4]<<24)|(bytes[b+i*4+1]<<16)|(bytes[b+i*4+2]<<8)|bytes[b+i*4+3])|0;
for(var i=16;i<64;i++){var x0=w[i-15],x1=w[i-2];var s0=rr(x0,7)^rr(x0,18)^(x0>>>3),s1=rr(x1,17)^rr(x1,19)^(x1>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)|0;}
var a=H[0],b2=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
for(var i=0;i<64;i++){
var S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f)^((~e)&g);
var t1=(h+S1+ch+K[i]+w[i])|0,S0=rr(a,2)^rr(a,13)^rr(a,22),maj=(a&b2)^(a&c)^(b2&c),t2=(S0+maj)|0;
h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b2;b2=a;a=(t1+t2)|0;}
H[0]=(H[0]+a)|0;H[1]=(H[1]+b2)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;}
var out='';for(var i=0;i<8;i++)out+=('00000000'+(H[i]>>>0).toString(16)).slice(-8);return out;}
var nonce=__NONCE__,diff=__DIFF__,zeros='';for(var z=0;z<diff;z++)zeros+='0';
(function(){var c=0,t0=Date.now();function step(){var end=c+200;for(;c<end;c++){var h=sha256(nonce+':'+c);if(h.substring(0,diff)===zeros){document.getElementById('st').innerText='验证通过 ('+(Date.now()-t0)+'ms)，正在进入…';
var xhr=new XMLHttpRequest();xhr.open('GET','/__kwaf_pow_verify?nonce='+encodeURIComponent(nonce)+'&ans='+c,true);xhr.onreadystatechange=function(){if(xhr.readyState===4){if(xhr.status===200){location.reload();}else{document.getElementById('st').innerText='验证超时，请刷新页面重试';}}};xhr.send(null);return;}}
if(c<3000000){setTimeout(step,0);}else{document.getElementById('st').innerText='计算超时，请刷新重试';}}step();})();
</script></body></html>`
	return strings.ReplaceAll(strings.ReplaceAll(tpl, "__NONCE__", strconv.Quote(nonce)), "__DIFF__", strconv.Itoa(diff))
}
