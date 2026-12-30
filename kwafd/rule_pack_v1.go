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
	"net"
	"os"
	"strings"
	"time"
)

// 本文件提供 v0.6.0 历史商业加密规则包（KWPK1：HKDF-SHA256 + AES-256-GCM + Ed25519 验签 +
// 机器码/有效期标记）的完整「解密恢复」与可选兼容打包能力。
//
// 定位说明（与 v0.6.1 起的开源承诺保持一致）：
//   - 默认新建规则包格式仍然是 KWPK2（纯 Ed25519 签名、内容公开），默认构建仍为可复现非混淆构建。
//   - 恢复 KWPK1 的目的是让持有历史 .kwafpack 与 LicenseKey 的用户能把旧加密包解开、恢复成
//     明文 JSON / 明文虚拟补丁继续维护，而不是重新默认启用加密或机器绑定。
//   - 解密恢复模式下，过期或绑定机器不一致的旧包仍允许用正确密钥解开（返回 expired / machine_mismatch
//     状态字段如实标注），避免历史资产因时间或换机永久锁死。

const packMagicV1 = "KWPK1"

// packHeaderV1 字段顺序必须与 v0.6.0 完全一致：Go 的 json.Marshal 按结构体字段声明顺序序列化，
// 顺序不同会导致 Ed25519 验签时的 canonicalHeader 字节不同。
type packHeaderV1 struct {
	Version   int    `json:"version"`
	PackID    string `json:"pack_id"`
	Name      string `json:"name"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	MachineID string `json:"machine_id,omitempty"`
	Salt      string `json:"salt"`
	Sig       string `json:"sig"`
}

// V1PackStatus 描述一个 KWPK1 包解密后的元信息（过期/绑机状态只做透明展示，不阻断恢复）
type V1PackStatus struct {
	Format       string `json:"format"`
	Encrypted    bool   `json:"encrypted"`
	Verified     bool   `json:"verified"`
	ExpiresAt    int64  `json:"expires_at"`
	Expired      bool   `json:"expired"`
	MachineID    string `json:"machine_id,omitempty"`
	MachineMatch bool   `json:"machine_match"`
	StatusNote   string `json:"status_note"`
}

// hkdfSHA256 标准 RFC 5869 HKDF（与 v0.6.0 实现逐字节一致，纯标准库无额外依赖）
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

func canonicalV1HeaderBytes(h packHeaderV1) []byte {
	h.Sig = ""
	b, _ := json.Marshal(h)
	return b
}

func packV1SigningDigest(h packHeaderV1, cipherBlob []byte) []byte {
	buf := append(canonicalV1HeaderBytes(h), cipherBlob...)
	sum := sha256.Sum256(buf)
	return sum[:]
}

// getMachineID 读取机器码（与 v0.6.0 算法一致：/etc/machine-id 优先，回退主机名+MAC 的 SHA-256）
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

// CreateEncryptedRulePack 生成与 v0.6.0 字节格式完全兼容的 KWPK1 加密规则包（仅用于旧格式兼容与回归测试）
func CreateEncryptedRulePack(payload packPayload, licenseKey string, privKeyRaw []byte, machineID string, validDays int) ([]byte, error) {
	if licenseKey == "" {
		return nil, errors.New("LicenseKey 不能为空")
	}
	if len(licenseKey) < 8 {
		return nil, errors.New("LicenseKey 长度至少 8 位")
	}
	if len(privKeyRaw) != ed25519.PrivateKeySize {
		return nil, errors.New("私钥长度无效")
	}
	if payload.Name == "" {
		payload.Name = "KWAF 规则包"
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	key := hkdfSHA256([]byte(licenseKey), salt, []byte("kwaf-pack-aes-256-gcm"), 32)
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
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
	var exp int64
	if validDays > 0 {
		exp = now.Add(time.Duration(validDays) * 24 * time.Hour).Unix()
	}
	h := packHeaderV1{
		Version: 1, PackID: hex.EncodeToString(salt[:6]), Name: payload.Name,
		IssuedAt: now.Unix(), ExpiresAt: exp, MachineID: machineID,
		Salt: hex.EncodeToString(salt),
	}
	h.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(privKeyRaw), packV1SigningDigest(h, cipherBlob)))
	hb, _ := json.Marshal(h)
	if len(hb) > 65536 {
		return nil, errors.New("规则包头部过大")
	}
	out := new(bytes.Buffer)
	out.WriteString(packMagicV1)
	_ = binary.Write(out, binary.BigEndian, uint32(len(hb)))
	out.Write(hb)
	out.Write(cipherBlob)
	return out.Bytes(), nil
}

// OpenEncryptedRulePack 解开 KWPK1 加密包：
//   - 若 vendorPub 非空则强制校验 Ed25519 签名（防篡改/防投毒）；verifyOnlySig=false 且 vendorPub 为空时
//     允许仅凭 LicenseKey 解密（用于离线恢复场景丢失验签公钥的应急情况，返回 Verified=false 明确提示）。
//   - 解密后校验 SecLang 规则合法性并规范化；过期与机器码不匹配不阻断解密，状态如实写入 V1PackStatus。
func OpenEncryptedRulePack(data []byte, licenseKey, vendorPub string) (packPayload, packHeaderV1, V1PackStatus, error) {
	st := V1PackStatus{Format: "KWPK1", Encrypted: true, MachineMatch: true}
	var payload packPayload
	var h packHeaderV1
	if len(data) < 9+32 || string(data[:5]) != packMagicV1 {
		return payload, h, st, errors.New("不是有效的 KWPK1 加密规则包（魔数不匹配）")
	}
	hlen := binary.BigEndian.Uint32(data[5:9])
	if hlen == 0 || hlen > 65536 || int(9+hlen) > len(data) {
		return payload, h, st, errors.New("规则包头部长度异常")
	}
	if err := json.Unmarshal(data[9:9+hlen], &h); err != nil {
		return payload, h, st, errors.New("规则包头部 JSON 解析失败")
	}
	cipherBlob := data[9+hlen:]
	if strings.TrimSpace(licenseKey) == "" {
		return payload, h, st, errors.New("该规则包为 KWPK1 加密格式，请填写解密密钥 LicenseKey")
	}

	if strings.TrimSpace(vendorPub) != "" {
		pubRaw, err := parseEd25519Key(vendorPub, ed25519.PublicKeySize)
		if err != nil {
			return payload, h, st, errors.New("厂商验签公钥无效: " + err.Error())
		}
		sigRaw, err := base64.StdEncoding.DecodeString(h.Sig)
		if err != nil || !ed25519.Verify(ed25519.PublicKey(pubRaw), packV1SigningDigest(h, cipherBlob), sigRaw) {
			return payload, h, st, errors.New("规则包 Ed25519 签名校验失败（文件被篡改或验签公钥不匹配）")
		}
		st.Verified = true
	}

	now := time.Now().Unix()
	st.ExpiresAt = h.ExpiresAt
	if h.ExpiresAt > 0 && now > h.ExpiresAt {
		st.Expired = true
	}
	curMID := getMachineID()
	st.MachineID = h.MachineID
	if h.MachineID != "" && h.MachineID != curMID {
		st.MachineMatch = false
	}

	var notes []string
	if st.Expired {
		notes = append(notes, "原授权已过期（已按恢复模式解开）")
	}
	if !st.MachineMatch {
		notes = append(notes, "绑定机器码与当前服务器不一致（已按恢复模式解开）")
	}
	if !st.Verified {
		notes = append(notes, "未提供验签公钥，未校验签名")
	}
	st.StatusNote = strings.Join(notes, "；")

	salt, err := hex.DecodeString(h.Salt)
	if err != nil || len(salt) != 16 {
		return payload, h, st, errors.New("规则包盐值无效")
	}
	if len(cipherBlob) < 12+16 {
		return payload, h, st, errors.New("规则包密文长度不足")
	}
	key := hkdfSHA256([]byte(licenseKey), salt, []byte("kwaf-pack-aes-256-gcm"), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return payload, h, st, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return payload, h, st, err
	}
	nonce := cipherBlob[:12]
	plain, err := gcm.Open(nil, nonce, cipherBlob[12:], nil)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return payload, h, st, errors.New("规则包解密失败（解密密钥 LicenseKey 不匹配或密文损坏）")
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()
	if err := json.Unmarshal(plain, &payload); err != nil {
		return payload, h, st, errors.New("规则包明文解析失败: " + err.Error())
	}
	patches, err := normalizePackPatches(payload.Patches)
	if err != nil {
		return payload, h, st, err
	}
	payload.Patches = patches
	return payload, h, st, nil
}

// openRulePackAuto 统一打开 KWPK2（纯签名公开）或 KWPK1（历史加密包）：
// 返回 payload、PackInfo 展示元信息、错误。
func openRulePackAuto(data []byte, vendorPub, licenseKey string) (packPayload, PackInfo, string, V1PackStatus, error) {
	var info PackInfo
	if len(data) >= 5 && string(data[:5]) == packMagicV1 {
		payload, h, st, err := OpenEncryptedRulePack(data, licenseKey, vendorPub)
		if err != nil {
			return payload, info, "", st, err
		}
		expStr := "旧版加密包 · 永久有效"
		if h.ExpiresAt > 0 {
			expStr = time.Unix(h.ExpiresAt, 0).Format("2006-01-02")
			if st.Expired {
				expStr += "（已过期恢复）"
			}
		}
		if st.StatusNote != "" {
			expStr = expStr + " · " + st.StatusNote
		}
		info = PackInfo{Format: "KWPK1", Encrypted: true, Name: h.Name, Rules: len(payload.Patches), Expires: expStr}
		return payload, info, h.PackID, st, nil
	}
	payload, h, err := OpenRulePack(data, vendorPub)
	if err != nil {
		return payload, info, "", V1PackStatus{}, err
	}
	info = PackInfo{Format: "KWPK2", Encrypted: false, Name: h.Name, Rules: len(payload.Patches), Expires: "开源永久免费"}
	st := V1PackStatus{Format: "KWPK2", Encrypted: false, Verified: true, MachineMatch: true}
	return payload, info, h.PackID, st, nil
}
