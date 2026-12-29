package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const packMagic = "KWPK1"

// packPatchStore 保存当前已在内存中成功解密的授权规则（绝不落明文盘）
var packPatchStore atomic.Value // []VirtualPatch

var packDirPath atomic.Value // string，默认 /www/server/kwaf/packs，测试可覆盖

func getPackDir() string {
	if v := packDirPath.Load(); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return "/www/server/kwaf/packs"
}

type packHeader struct {
	Version   int    `json:"version"`
	PackID    string `json:"pack_id"`
	Name      string `json:"name"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"` // 0 表示不过期
	MachineID string `json:"machine_id,omitempty"`
	Salt      string `json:"salt"` // hex 16B
	Sig       string `json:"sig"`  // Ed25519(base64)，覆盖 canonicalHeader || ciphertext
}

type packPayload struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Patches     []VirtualPatch `json:"patches"`
}

type PackInfo struct {
	File    string `json:"file"`
	Name    string `json:"name"`
	Rules   int    `json:"rules"`
	Expires string `json:"expires"`
}

// hkdfSHA256 标准 RFC 5869 HKDF（纯标准库实现，避免额外外部依赖）
func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(secret)
	prk := mac.Sum(nil)
	var out, t []byte
	counter := byte(1)
	for len(out) < length {
		m2 := hmac.New(sha256.New, prk)
		m2.Write(t)
		m2.Write(info)
		m2.Write([]byte{counter})
		t = m2.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:length]
}

func canonicalHeaderBytes(h packHeader) []byte {
	h.Sig = ""
	b, _ := json.Marshal(h)
	return b
}

func packSigningDigest(h packHeader, cipherBlob []byte) []byte {
	h2 := sha256.Sum256(append(canonicalHeaderBytes(h), cipherBlob...))
	return h2[:]
}

func getMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(string(b))
			if len(s) >= 16 {
				return s
			}
		}
	}
	host, _ := os.Hostname()
	macs := ""
	if ifs, err := net.Interfaces(); err == nil {
		for _, itf := range ifs {
			if len(itf.HardwareAddr) > 0 {
				macs += itf.HardwareAddr.String() + ";"
			}
		}
	}
	sum := sha256.Sum256([]byte("kwaf-fallback-machine|" + host + "|" + macs))
	return hex.EncodeToString(sum[:16])
}

func parseEd25519Key(s string, expectLen int) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("密钥为空")
	}
	var raw []byte
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		raw = b
	} else if b, err := hex.DecodeString(s); err == nil {
		raw = b
	} else {
		return nil, errors.New("密钥格式错误（应为 base64 或 hex 编码）")
	}
	if expectLen > 0 && len(raw) != expectLen {
		return nil, fmt.Errorf("密钥长度不正确（期望 %d 字节，实际 %d 字节）", expectLen, len(raw))
	}
	return raw, nil
}

// CreateRulePack 离线打包工具使用：用厂商私钥签名 + LicenseKey 派生 AES-256-GCM 密钥加密
func CreateRulePack(payload packPayload, licenseKey string, privKeyRaw []byte, machineID string, validDays int) ([]byte, error) {
	if licenseKey == "" {
		return nil, errors.New("LicenseKey 不能为空")
	}
	if len(privKeyRaw) != ed25519.PrivateKeySize {
		return nil, errors.New("私钥长度无效")
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)

	key := hkdfSHA256([]byte(licenseKey), salt, []byte("kwaf-pack-aes-256-gcm"), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	cipherBlob := append(append([]byte{}, nonce...), ct...)

	now := time.Now()
	exp := int64(0)
	if validDays > 0 {
		exp = now.Add(time.Duration(validDays) * 24 * time.Hour).Unix()
	}
	h := packHeader{
		Version: 1, PackID: hex.EncodeToString(salt[:6]), Name: payload.Name,
		IssuedAt: now.Unix(), ExpiresAt: exp, MachineID: machineID,
		Salt: hex.EncodeToString(salt),
	}
	h.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(privKeyRaw), packSigningDigest(h, cipherBlob)))
	hb, _ := json.Marshal(h)
	if len(hb) > 65536 {
		return nil, errors.New("规则包头部过大")
	}
	out := new(bytes.Buffer)
	out.WriteString(packMagic)
	_ = binary.Write(out, binary.BigEndian, uint32(len(hb)))
	out.Write(hb)
	out.Write(cipherBlob)
	return out.Bytes(), nil
}

// OpenRulePack 验签 + 机器码/有效期校验 + 内存解密（明文只留在内存中）
func OpenRulePack(data []byte, licenseKey, vendorPub string) (packPayload, packHeader, error) {
	var payload packPayload
	var h packHeader
	if len(data) < 9+32 || string(data[:5]) != packMagic {
		return payload, h, errors.New("不是有效的 KWAF 规则包文件（魔数不匹配）")
	}
	hlen := binary.BigEndian.Uint32(data[5:9])
	if hlen == 0 || hlen > 65536 || int(9+hlen) > len(data) {
		return payload, h, errors.New("规则包头部长度异常")
	}
	if err := json.Unmarshal(data[9:9+hlen], &h); err != nil {
		return payload, h, errors.New("规则包头部 JSON 解析失败")
	}
	cipherBlob := data[9+hlen:]
	pubRaw, err := parseEd25519Key(vendorPub, ed25519.PublicKeySize)
	if err != nil {
		return payload, h, errors.New("厂商验签公钥无效: " + err.Error())
	}
	sigRaw, err := base64.StdEncoding.DecodeString(h.Sig)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pubRaw), packSigningDigest(h, cipherBlob), sigRaw) {
		return payload, h, errors.New("规则包 Ed25519 签名校验失败（文件被篡改或非本厂商签发）")
	}
	now := time.Now().Unix()
	if h.ExpiresAt > 0 && now > h.ExpiresAt {
		return payload, h, errors.New("规则包授权已过期")
	}
	if h.MachineID != "" && h.MachineID != getMachineID() {
		return payload, h, errors.New("规则包绑定的机器码与当前服务器不一致")
	}
	salt, err := hex.DecodeString(h.Salt)
	if err != nil || len(salt) != 16 {
		return payload, h, errors.New("规则包盐值无效")
	}
	if len(cipherBlob) < 12+16 {
		return payload, h, errors.New("规则包密文长度不足")
	}
	key := hkdfSHA256([]byte(licenseKey), salt, []byte("kwaf-pack-aes-256-gcm"), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return payload, h, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return payload, h, err
	}
	nonce := cipherBlob[:12]
	plain, err := gcm.Open(nil, nonce, cipherBlob[12:], nil)
	if err != nil {
		// 清空派生密钥
		for i := range key {
			key[i] = 0
		}
		return payload, h, errors.New("规则包解密失败（解密密钥 LicenseKey 不匹配或密文损坏）")
	}
	if err := json.Unmarshal(plain, &payload); err != nil {
		return payload, h, errors.New("规则包明文解析失败")
	}
	for i := range payload.Patches {
		p := &payload.Patches[i]
		p.Enabled = true
		if p.Action != "log" {
			p.Action = "block"
		}
		if err := validateVirtualPatchRule(p.Rule); err != nil {
			return payload, h, fmt.Errorf("规则包内补丁 %s 规则不合法: %v", p.Name, err)
		}
	}
	// 清除内存中的明文临时缓冲
	for i := range plain {
		plain[i] = 0
	}
	return payload, h, nil
}

// reloadLicensedPacks 从磁盘读取加密的 .kwafpack 文件，内存解密后重新编译引擎（明文绝不写入 config.json）
func (a *App) reloadLicensedPacks() (int, int, error) {
	cfg := a.getConfig()
	dir := getPackDir()
	patterns, _ := filepath.Glob(filepath.Join(dir, "*.kwafpack"))
	var allRules []VirtualPatch
	infos := make([]PackInfo, 0)
	var errs []string

	for _, f := range patterns {
		b, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, filepath.Base(f)+": 读取失败")
			continue
		}
		payload, hdr, err := OpenRulePack(b, cfg.Advanced.LicenseKey, cfg.Advanced.PackVendorPubKey)
		if err != nil {
			errs = append(errs, filepath.Base(f)+": "+err.Error())
			continue
		}
		allRules = append(allRules, payload.Patches...)
		expStr := "永久有效"
		if hdr.ExpiresAt > 0 {
			expStr = time.Unix(hdr.ExpiresAt, 0).Format("2006-01-02")
		}
		infos = append(infos, PackInfo{File: filepath.Base(f), Name: hdr.Name, Rules: len(payload.Patches), Expires: expStr})
	}
	if allRules == nil {
		allRules = []VirtualPatch{}
	}
	packPatchStore.Store(allRules)

	// 试编译确保加入规则包后引擎可正常编译
	if box, err := a.engine.CompileOnly(cfg, nil); err == nil {
		a.engine.Swap(box)
	} else if len(allRules) > 0 {
		return 0, 0, fmt.Errorf("规则包规则编译失败: %v", err)
	}

	adv := a.getAdv()
	adv.packInfosMu.Lock()
	adv.packInfos = infos
	adv.packErrs = errs
	adv.packInfosMu.Unlock()
	return len(infos), len(allRules), nil
}

func (a *App) handleLicensePackAdmin(w http.ResponseWriter, r *http.Request) {
	adv := a.getAdv()
	switch {
	case r.URL.Path == "/api/license/status" && r.Method == "GET":
		adv.packInfosMu.RLock()
		infos := adv.packInfos
		errs := adv.packErrs
		adv.packInfosMu.RUnlock()
		if infos == nil {
			infos = []PackInfo{}
		}
		cfg := a.getConfig()
		packsDir := getPackDir()
		_ = os.MkdirAll(packsDir, 0700)
		onDisk := 0
		if fs, err := os.ReadDir(packsDir); err == nil {
			for _, f := range fs {
				if strings.HasSuffix(f.Name(), ".kwafpack") {
					onDisk++
				}
			}
		}
		ruleCnt := 0
		if pv := packPatchStore.Load(); pv != nil {
			ruleCnt = len(pv.([]VirtualPatch))
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "machine_id": getMachineID(),
			"vendor_pubkey_set": cfg.Advanced.PackVendorPubKey != "",
			"license_key_set":   cfg.Advanced.LicenseKey != "",
			"packs_dir":         packsDir, "on_disk_count": onDisk,
			"loaded_count": len(infos), "loaded_rules": ruleCnt,
			"packs": infos, "errors": errs,
		})

	case r.URL.Path == "/api/packs/import" && r.Method == "POST":
		var req struct {
			Filename string `json:"filename"`
			DataB64  string `json:"data_base64"`
		}
		if err := readBodyJSON(r, &req); err != nil || req.DataB64 == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "缺少规则包数据"})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(req.DataB64)
		if err != nil || len(raw) == 0 || len(raw) > 32*1024*1024 {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "Base64 解码失败或文件超过 32MB"})
			return
		}
		cfg := a.getConfig()
		payload, hdr, err := OpenRulePack(raw, cfg.Advanced.LicenseKey, cfg.Advanced.PackVendorPubKey)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "导入前校验失败：" + err.Error()})
			return
		}
		// 先合并试编译检查（含当前已激活的规则包规则），确认不会破坏线上引擎
		combined := append([]VirtualPatch{}, payload.Patches...)
		if pv := packPatchStore.Load(); pv != nil {
			combined = append(combined, pv.([]VirtualPatch)...)
		}
		if _, err := a.engine.CompileOnly(mergeCandidatePackRules(cfg, combined), nil); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "规则包内规则无法编译通过: " + err.Error()})
			return
		}
		name := strings.TrimSuffix(filepath.Base(strings.TrimSpace(req.Filename)), ".kwafpack")
		if name == "" || name == "." || strings.HasPrefix(name, ".") {
			name = hdr.PackID
		}
		// 仅保留安全文件名字符
		name = sanitizePackFilename(name)
		savePath := filepath.Join(getPackDir(), name+".kwafpack")
		if err := writePackAtomic(savePath, raw); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "写入加密规则包失败: " + err.Error()})
			return
		}
		cntPacks, cntRules, lerr := a.reloadLicensedPacks()
		jsonResponse(w, 200, map[string]interface{}{
			"ok": lerr == nil, "msg": fmt.Sprintf("规则包「%s」已验签导入并内存激活（含 %d 条规则）", hdr.Name, len(payload.Patches)),
			"error": lerrStr(lerr), "loaded_packs": cntPacks, "loaded_rules": cntRules,
		})

	case r.URL.Path == "/api/packs/delete" && r.Method == "POST":
		var req struct {
			Filename string `json:"filename"`
		}
		if err := readBodyJSON(r, &req); err != nil || req.Filename == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "缺少文件名"})
			return
		}
		safe := sanitizePackFilename(strings.TrimSuffix(filepath.Base(req.Filename), ".kwafpack")) + ".kwafpack"
		_ = os.Remove(filepath.Join(getPackDir(), safe))
		np, nr, lerr := a.reloadLicensedPacks()
		if err := a.engine.Apply(a.getConfig()); err != nil {
			lerr = err
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": lerr == nil, "msg": "规则包已移除", "loaded_packs": np, "loaded_rules": nr, "error": lerrStr(lerr)})

	case r.URL.Path == "/api/packs/reload" && r.Method == "POST":
		np, nr, lerr := a.reloadLicensedPacks()
		jsonResponse(w, 200, map[string]interface{}{"ok": lerr == nil, "loaded_packs": np, "loaded_rules": nr, "error": lerrStr(lerr)})
	default:
		jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "not found"})
	}
}

func mergeCandidatePackRules(cfg *Config, rules []VirtualPatch) *Config {
	next := cloneConfig(cfg)
	next.VirtualPatches = append(append([]VirtualPatch{}, cfg.VirtualPatches...), rules...)
	return next
}

func lerrStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func sanitizePackFilename(name string) string {
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, name)
	if name == "" || name == "." || name == ".." {
		return "kwaf_pack"
	}
	if len(name) > 80 {
		name = name[:80]
	}
	return name
}

func writePackAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RunPackCLI 离线命令行工具入口（供厂商离线签发加密规则包）：
//
//	kwafd pack-keygen --dir ./keys
//	kwafd pack-rules --in rules.json --out pack.kwafpack --key LICENSE --priv keys/vendor_private.key --days 365 [--machine-id xxx] [--name 名称]
//	kwafd unpack-rules --in pack.kwafpack --key LICENSE --pub keys/vendor_public.key
func RunPackCLI(args []string) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	cmd := args[0]
	if cmd != "pack-keygen" && cmd != "pack-rules" && cmd != "unpack-rules" {
		return false, 0
	}
	flags := map[string]string{}
	for i := 1; i < len(args); i += 2 {
		if strings.HasPrefix(args[i], "--") && i+1 < len(args) {
			flags[strings.TrimPrefix(args[i], "--")] = args[i+1]
		}
	}
	switch cmd {
	case "pack-keygen":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintln(os.Stderr, "生成密钥失败:", err)
			return true, 1
		}
		dir := flags["dir"]
		if dir == "" {
			dir = "."
		}
		_ = os.MkdirAll(dir, 0700)
		privB64 := base64.StdEncoding.EncodeToString(priv)
		pubB64 := base64.StdEncoding.EncodeToString(pub)
		_ = os.WriteFile(filepath.Join(dir, "vendor_private.key"), []byte(privB64+"\n"), 0600)
		_ = os.WriteFile(filepath.Join(dir, "vendor_public.key"), []byte(pubB64+"\n"), 0644)
		fmt.Println("厂商 Ed25519 密钥对已生成（请离线妥善保管 vendor_private.key，切勿泄露）")
		fmt.Println("公钥（填入 KWAF 授权设置 pack_vendor_pubkey）:")
		fmt.Println(pubB64)
		return true, 0
	case "pack-rules":
		inPath, outPath := flags["in"], flags["out"]
		privB, err := os.ReadFile(flags["priv"])
		if err != nil {
			privB = []byte(flags["priv"])
		}
		privRaw, perr := parseEd25519Key(string(privB), ed25519.PrivateKeySize)
		if perr != nil {
			fmt.Fprintln(os.Stderr, "私钥读取失败:", perr)
			return true, 1
		}
		plainB, rerr := os.ReadFile(inPath)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "读取补丁 JSON 失败:", rerr)
			return true, 1
		}
		payload := packPayload{Name: flags["name"], Description: "KWAF 商业加密规则包"}
		if payload.Name == "" {
			payload.Name = "KWAF 商业规则包"
		}
		if err := json.Unmarshal(plainB, &payload.Patches); err != nil {
			// 兼容 {"patches":[...]} 结构
			var wrap struct {
				Name        string         `json:"name"`
				Description string         `json:"description"`
				Patches     []VirtualPatch `json:"patches"`
			}
			if err2 := json.Unmarshal(plainB, &wrap); err2 != nil || len(wrap.Patches) == 0 {
				fmt.Fprintln(os.Stderr, "补丁 JSON 解析失败（应为 VirtualPatch 数组或含 patches 字段的对象）:", err)
				return true, 1
			}
			payload.Patches = wrap.Patches
			if wrap.Name != "" {
				payload.Name = wrap.Name
			}
			payload.Description = wrap.Description
		}
		days := 365
		if d := flags["days"]; d != "" {
			fmt.Sscanf(d, "%d", &days)
		}
		blob, err := CreateRulePack(payload, flags["key"], privRaw, flags["machine-id"], days)
		if err != nil {
			fmt.Fprintln(os.Stderr, "打包失败:", err)
			return true, 1
		}
		if err := os.WriteFile(outPath, blob, 0640); err != nil {
			fmt.Fprintln(os.Stderr, "写出文件失败:", err)
			return true, 1
		}
		fmt.Printf("已生成签名加密规则包 %s（%d 条规则，机器绑定=%s，有效期天数=%d，大小=%d 字节）\n", outPath, len(payload.Patches), map[bool]string{true: flags["machine-id"], false: "不绑定"}[flags["machine-id"] != ""], days, len(blob))
		return true, 0
	case "unpack-rules":
		data, err := os.ReadFile(flags["in"])
		if err != nil {
			fmt.Fprintln(os.Stderr, "读取失败:", err)
			return true, 1
		}
		pubB, perr := os.ReadFile(flags["pub"])
		if perr != nil {
			pubB = []byte(flags["pub"])
		}
		payload, hdr, err := OpenRulePack(data, flags["key"], string(pubB))
		if err != nil {
			fmt.Fprintln(os.Stderr, "验签/解密失败:", err)
			return true, 1
		}
		b, _ := json.MarshalIndent(map[string]interface{}{"header": hdr, "payload": payload}, "", "  ")
		fmt.Println(string(b))
		return true, 0
	}
	return false, 0
}
