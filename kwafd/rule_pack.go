package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// packMagicV2 开源签名规则包（KWPK2）：
// 内容仅做 Ed25519 数字签名防篡改（可选 gzip 压缩减小体积），不做加密、不绑定机器码、不限制到期时间。
// 任何规则包导入后均可通过 /api/packs/view 查看完整明文规则，完全透明可审计。
const packMagicV2 = "KWPK2"

// packPatchStore 保存当前已验签激活的外部规则包规则（热编译进 Coraza 引擎）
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
	Version  int    `json:"version"`
	PackID   string `json:"pack_id"`
	Name     string `json:"name"`
	IssuedAt int64  `json:"issued_at"`
	Encoding string `json:"encoding"` // plain / gzip
	Sig      string `json:"sig"`      // Ed25519(base64)，覆盖 canonicalHeader || bodyBlob
}

type packPayload struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Patches     []VirtualPatch `json:"patches"`
}

type PackInfo struct {
	File      string `json:"file"`
	Name      string `json:"name"`
	Rules     int    `json:"rules"`
	Expires   string `json:"expires"` // 开源规则包恒为「开源永久免费」
	Format    string `json:"format"`  // KWPK2 / KWPK1
	Encrypted bool   `json:"encrypted"`
}

func canonicalHeaderBytes(h packHeader) []byte {
	h.Sig = ""
	b, _ := json.Marshal(h)
	return b
}

func packSigningDigest(h packHeader, bodyBlob []byte) []byte {
	buf := append(canonicalHeaderBytes(h), bodyBlob...)
	sum := sha256.Sum256(buf)
	return sum[:]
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

func normalizePackPatches(patches []VirtualPatch) ([]VirtualPatch, error) {
	if len(patches) == 0 {
		return nil, errors.New("规则包内没有规则")
	}
	if len(patches) > 2000 {
		return nil, errors.New("单个规则包规则数不能超过 2000 条")
	}
	out := make([]VirtualPatch, len(patches))
	copy(out, patches)
	for i := range out {
		p := &out[i]
		p.Name = strings.TrimSpace(p.Name)
		p.Rule = strings.TrimSpace(p.Rule)
		if err := validateVirtualPatchRule(p.Rule); err != nil {
			return nil, fmt.Errorf("第 %d 条规则（%s）不合法: %v", i+1, p.Name, err)
		}
		p.Enabled = true
		if p.Action != "log" {
			p.Action = "block"
		}
		if p.Severity == "" {
			p.Severity = "high"
		}
	}
	return out, nil
}

// CreateRulePack 使用 Ed25519 私钥对明文规则（可选 gzip 压缩）签名生成开源规则包
func CreateRulePack(payload packPayload, privKeyRaw []byte, useGzip bool) ([]byte, error) {
	if len(privKeyRaw) != ed25519.PrivateKeySize {
		return nil, errors.New("私钥长度无效")
	}
	if payload.Name == "" {
		payload.Name = "KWAF 开源规则包"
	}
	patches, err := normalizePackPatches(payload.Patches)
	if err != nil {
		return nil, err
	}
	payload.Patches = patches

	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	encodingName := "plain"
	var bodyBlob []byte
	if useGzip {
		encodingName = "gzip"
		buf := &bytes.Buffer{}
		gw := gzip.NewWriter(buf)
		// 固定零时间戳，保证相同输入生成的包字节可复现
		gw.Header.ModTime = time.Time{}
		gw.Header.OS = 255
		if _, err := gw.Write(plain); err != nil {
			return nil, err
		}
		if err := gw.Close(); err != nil {
			return nil, err
		}
		bodyBlob = buf.Bytes()
	} else {
		bodyBlob = plain
	}

	now := time.Now().Unix()
	h := packHeader{
		Version: 2, Name: payload.Name, IssuedAt: now, Encoding: encodingName,
		PackID: hex.EncodeToString([]byte(fmt.Sprintf("%x", sha256.Sum256(plain)))[:6]),
	}
	h.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(privKeyRaw), packSigningDigest(h, bodyBlob)))
	hb, _ := json.Marshal(h)
	if len(hb) > 65536 {
		return nil, errors.New("规则包头部过大")
	}
	out := new(bytes.Buffer)
	out.WriteString(packMagicV2)
	_ = binary.Write(out, binary.BigEndian, uint32(len(hb)))
	out.Write(hb)
	out.Write(bodyBlob)
	return out.Bytes(), nil
}

// OpenRulePack 校验 Ed25519 签名并读取规则内容（无加密、无机器码限制、无到期限制，明文完全公开可读）
func OpenRulePack(data []byte, vendorPub string) (packPayload, packHeader, error) {
	var payload packPayload
	var h packHeader
	if len(data) < 10 || string(data[:5]) != packMagicV2 {
		return payload, h, errors.New("不是有效的 KWPK2 开源签名规则包（如需导入纯文本规则请直接使用 .json 文件）")
	}
	hlen := binary.BigEndian.Uint32(data[5:9])
	if hlen == 0 || hlen > 65536 || int(9+hlen) > len(data) {
		return payload, h, errors.New("规则包头部长度异常")
	}
	if err := json.Unmarshal(data[9:9+hlen], &h); err != nil {
		return payload, h, errors.New("规则包头部 JSON 解析失败")
	}
	bodyBlob := data[9+hlen:]
	pubRaw, err := parseEd25519Key(vendorPub, ed25519.PublicKeySize)
	if err != nil {
		return payload, h, errors.New("验签公钥无效（请先在设置中填入规则包签发方的 Ed25519 公钥）: " + err.Error())
	}
	sigRaw, err := base64.StdEncoding.DecodeString(h.Sig)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pubRaw), packSigningDigest(h, bodyBlob), sigRaw) {
		return payload, h, errors.New("规则包 Ed25519 签名校验失败（内容被篡改或公钥不匹配）")
	}

	var plain []byte
	switch h.Encoding {
	case "", "plain":
		plain = bodyBlob
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(bodyBlob))
		if err != nil {
			return payload, h, errors.New("规则包 gzip 解压失败: " + err.Error())
		}
		plain, err = io.ReadAll(io.LimitReader(gr, 64*1024*1024))
		gr.Close()
		if err != nil {
			return payload, h, errors.New("规则包解压数据读取失败: " + err.Error())
		}
	default:
		return payload, h, errors.New("未知的规则包编码格式: " + h.Encoding)
	}
	if err := json.Unmarshal(plain, &payload); err != nil {
		return payload, h, errors.New("规则包内容 JSON 解析失败: " + err.Error())
	}
	patches, err := normalizePackPatches(payload.Patches)
	if err != nil {
		return payload, h, err
	}
	payload.Patches = patches
	return payload, h, nil
}

// parsePlainRuleJSON 解析未加密的 JSON 规则文件（支持数组、{name, patches}、unpack-rules 输出三种格式）
func parsePlainRuleJSON(raw []byte) (packPayload, error) {
	var payload packPayload
	trim := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trim) == 0 || len(trim) > 32*1024*1024 {
		return payload, errors.New("JSON 规则文件为空或超过 32MB")
	}
	switch trim[0] {
	case '[':
		if err := json.Unmarshal(trim, &payload.Patches); err != nil {
			return payload, errors.New("规则数组解析失败: " + err.Error())
		}
		payload.Name = "导入的 JSON 规则"
	case '{':
		// 先按标准 payload 或含 payload 字段的结构解析
		var wrap struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			Patches     []VirtualPatch `json:"patches"`
			Payload     *packPayload   `json:"payload"`
		}
		if err := json.Unmarshal(trim, &wrap); err != nil {
			return payload, errors.New("JSON 规则对象解析失败: " + err.Error())
		}
		if wrap.Payload != nil {
			payload = *wrap.Payload
		} else {
			payload.Name = wrap.Name
			payload.Description = wrap.Description
			payload.Patches = wrap.Patches
		}
		if payload.Name == "" {
			payload.Name = "导入的 JSON 规则"
		}
	default:
		return payload, errors.New("文件既不是 KWPK2 规则包，也不是合法的 JSON 规则文件")
	}
	patches, err := normalizePackPatches(payload.Patches)
	if err != nil {
		return payload, err
	}
	payload.Patches = patches
	return payload, nil
}

// reloadRulePacks 从磁盘读取 .kwafpack 验签后热编译进引擎（明文规则随包公开，不含机密）
func (a *App) reloadRulePacks() (int, int, error) {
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
		payload, info, _, _, err := openRulePackAuto(b, cfg.Advanced.PackVendorPubKey, cfg.Advanced.LicenseKey)
		if err != nil {
			errs = append(errs, filepath.Base(f)+": "+err.Error())
			continue
		}
		allRules = append(allRules, payload.Patches...)
		info.File = filepath.Base(f)
		infos = append(infos, info)
	}
	if allRules == nil {
		allRules = []VirtualPatch{}
	}
	prevRules := []VirtualPatch{}
	if pv := packPatchStore.Load(); pv != nil {
		prevRules, _ = pv.([]VirtualPatch)
	}
	packPatchStore.Store(allRules)

	box, err := a.engine.CompileOnly(cfg, nil)
	if err != nil {
		if len(allRules) > 0 {
			packPatchStore.Store(prevRules)
			if oldBox, oldErr := a.engine.CompileOnly(cfg, nil); oldErr == nil {
				a.engine.Swap(oldBox)
			}
			return 0, 0, fmt.Errorf("规则包规则编译失败（已恢复原规则库）: %v", err)
		}
	} else {
		a.engine.Swap(box)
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
		if errs == nil {
			errs = []string{}
		}
		cfg := a.getConfig()
		packsDir := getPackDir()
		_ = os.MkdirAll(packsDir, 0755)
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
			"ok":                true,
			"format_version":    2,
			"pack_mode":         "ed25519-signed-open",
			"legacy_kwpack_v1":  true,
			"machine_id":        getMachineID(),
			"license_key_set":   cfg.Advanced.LicenseKey != "",
			"vendor_pubkey_set": cfg.Advanced.PackVendorPubKey != "",
			"packs_dir":         packsDir,
			"on_disk_count":     onDisk,
			"loaded_count":      len(infos),
			"loaded_rules":      ruleCnt,
			"packs":             infos,
			"errors":            errs,
		})

	case r.URL.Path == "/api/packs/view" && r.Method == "POST":
		var req struct {
			Filename   string `json:"filename"`
			LicenseKey string `json:"license_key"`
		}
		if err := readBodyJSON(r, &req); err != nil || strings.TrimSpace(req.Filename) == "" {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "缺少规则包文件名"})
			return
		}
		raw, safe, err := readPackFileSafe(req.Filename)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "读取规则包失败: " + err.Error()})
			return
		}
		cfg := a.getConfig()
		payload, info, packID, st, err := openRulePackAuto(raw, cfg.Advanced.PackVendorPubKey, effectivePackLicenseKey(cfg, req.LicenseKey))
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "规则包读取/验签/解密失败: " + err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "name": info.Name, "pack_id": packID, "encoding": "plain",
			"format": st.Format, "encrypted": st.Encrypted, "verified": st.Verified,
			"expired": st.Expired, "machine_mismatch": !st.MachineMatch, "status_note": st.StatusNote,
			"patches": payload.Patches, "description": payload.Description, "filename": safe,
		})

	case r.URL.Path == "/api/packs/import" && r.Method == "POST":
		var req struct {
			Filename         string `json:"filename"`
			DataB64          string `json:"data_base64"`
			Force            bool   `json:"force"`
			LicenseKey       string `json:"license_key"`
			SaveLicenseKey   bool   `json:"save_license_key"`
			RecoverPlaintext bool   `json:"recover_plaintext"`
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
		trimRaw := bytes.TrimSpace(raw)
		// 分支一：明文 JSON 规则文件，直接导入到「规则与补丁」列表（可逐条编辑/停用/删除，完全透明）
		if len(trimRaw) > 0 && (trimRaw[0] == '[' || trimRaw[0] == '{') {
			payload, perr := parsePlainRuleJSON(raw)
			if perr != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "JSON 规则解析失败：" + perr.Error()})
				return
			}
			next, added := buildVirtualPatchImportNext(a.getConfig(), payload.Patches)
			if _, err := a.applyNewConfigPrecheck(next, "导入开源 JSON 规则包", req.Force); err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			jsonResponse(w, 200, map[string]interface{}{
				"ok": true, "added": added, "imported_to": "virtual_patches",
				"msg": fmt.Sprintf("已将 %d 条公开规则导入「规则与补丁」列表并热生效（可逐条查看与编辑）", added),
			})
			return
		}

		// 分支二：KWPK2 纯签名包，或 KWPK1 历史加密包（解密恢复）
		cfg := a.getConfig()
		licenseKey := effectivePackLicenseKey(cfg, req.LicenseKey)
		payload, info, packID, st, err := openRulePackAuto(raw, cfg.Advanced.PackVendorPubKey, licenseKey)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "导入前验签/解密失败：" + err.Error()})
			return
		}

		// 子分支：历史 KWPK1 加密包选择「解密恢复为明文补丁」，直接写入规则与补丁列表（以后不再依赖密钥）
		if req.RecoverPlaintext {
			next, added := buildVirtualPatchImportNext(cfg, payload.Patches)
			if req.SaveLicenseKey && strings.TrimSpace(req.LicenseKey) != "" {
				next.Advanced.LicenseKey = strings.TrimSpace(req.LicenseKey)
			}
			upSafe := sanitizePackFilename(strings.TrimSuffix(strings.TrimSuffix(filepath.Base(req.Filename), ".kwafpack"), ".kwafpack")) + ".kwafpack"
			if err := a.recoverPackToPlaintextAtomic(next, upSafe, "解密恢复 KWPK1 规则包为明文虚拟补丁", req.Force); err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			jsonOut, _ := json.MarshalIndent(map[string]interface{}{"name": payload.Name, "description": payload.Description, "patches": payload.Patches}, "", "  ")
			baseName := strings.TrimSuffix(upSafe, ".kwafpack")
			recName := sanitizePackFilename(baseName) + ".decrypted.json"
			_ = writePackAtomic(filepath.Join(getPackDir(), recName), jsonOut)
			jsonResponse(w, 200, map[string]interface{}{
				"ok": true, "added": added, "imported_to": "virtual_patches", "format": st.Format,
				"recovered_json": recName, "patches": payload.Patches,
				"msg": fmt.Sprintf("已将加密包「%s」解密并恢复 %d 条规则到「规则与补丁」列表（原包若已激活已自动备份停用），同时导出明文 JSON %s", info.Name, added, recName),
			})
			return
		}

		// 作为包激活：KWPK1 包若提供了解密密钥，持久化到 Advanced.LicenseKey 以保证重启/重载后仍能内存解密
		if st.Encrypted {
			next := cloneConfig(cfg)
			if strings.TrimSpace(licenseKey) != "" {
				next.Advanced.LicenseKey = strings.TrimSpace(licenseKey)
			}
			if strings.TrimSpace(req.LicenseKey) != "" && next.Advanced.LicenseKey != cfg.Advanced.LicenseKey {
				if _, err := a.applyNewConfig(next); err != nil {
					jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "保存规则包解密密钥失败: " + err.Error()})
					return
				}
			}
		}

		// packPatchStore 仅在编译时读取，运行中的请求走原子 box 指针；临时替换试编译后立即恢复，零影响线上流量
		prevStore := []VirtualPatch{}
		if pv := packPatchStore.Load(); pv != nil {
			if ps, ok := pv.([]VirtualPatch); ok {
				prevStore = ps
			}
		}
		combined := append(append([]VirtualPatch{}, prevStore...), payload.Patches...)
		packPatchStore.Store(combined)
		candBox, compileErr := a.engine.CompileOnly(cfg, nil)
		packPatchStore.Store(prevStore)
		if compileErr != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "规则包内规则无法编译通过: " + compileErr.Error()})
			return
		}
		precheck := runNormalTrafficPrecheck(a, candBox, cfg.Advanced.UpdatePrecheckMaxFP, req.Force)
		if ok, _ := precheck["passed"].(bool); !ok {
			precheck["ok"] = false
			precheck["error"] = precheck["message"]
			jsonResponse(w, 200, precheck)
			return
		}
		name := strings.TrimSuffix(filepath.Base(strings.TrimSpace(req.Filename)), ".kwafpack")
		if name == "" || name == "." || strings.HasPrefix(name, ".") {
			name = packID
		}
		name = sanitizePackFilename(name)
		savePath := filepath.Join(getPackDir(), name+".kwafpack")
		if err := writePackAtomic(savePath, raw); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "写入规则包文件失败: " + err.Error()})
			return
		}
		cntPacks, cntRules, lerr := a.reloadRulePacks()
		msgSuffix := "可随时点击「查看明文」审阅"
		if st.Encrypted {
			msgSuffix = "旧版加密包已内存解密激活，也可点击「解密恢复」转为永久明文补丁"
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": lerr == nil, "format": st.Format, "encrypted": st.Encrypted,
			"msg":   fmt.Sprintf("规则包「%s」已导入并激活（%d 条规则，%s）", info.Name, len(payload.Patches), msgSuffix),
			"error": lerrStr(lerr), "loaded_packs": cntPacks, "loaded_rules": cntRules, "precheck": precheck,
		})

	case r.URL.Path == "/api/packs/decrypt_export" && r.Method == "POST":
		var req struct {
			Filename        string `json:"filename"`
			DataB64         string `json:"data_base64"`
			LicenseKey      string `json:"license_key"`
			SaveLicenseKey  bool   `json:"save_license_key"`
			ImportToPatches bool   `json:"import_to_patches"`
			WriteJSON       bool   `json:"write_json"`
			Force           bool   `json:"force"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "请求体 JSON 解析失败: " + err.Error()})
			return
		}
		cfg := a.getConfig()
		var raw []byte
		baseName := ""
		if strings.TrimSpace(req.DataB64) != "" {
			b, err := base64.StdEncoding.DecodeString(req.DataB64)
			if err != nil || len(b) == 0 || len(b) > 32*1024*1024 {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "Base64 解码失败或文件超过 32MB"})
				return
			}
			raw = b
			baseName = strings.TrimSuffix(sanitizePackFilename(strings.TrimSuffix(filepath.Base(req.Filename), ".kwafpack")), ".kwafpack")
		} else if strings.TrimSpace(req.Filename) != "" {
			b, safe, err := readPackFileSafe(req.Filename)
			if err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "读取规则包失败: " + err.Error()})
				return
			}
			raw = b
			baseName = strings.TrimSuffix(safe, ".kwafpack")
		} else {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "请提供规则包文件名或 data_base64"})
			return
		}
		if baseName == "" || baseName == "kwaf_pack" {
			baseName = "recovered_pack"
		}
		licenseKey := effectivePackLicenseKey(cfg, req.LicenseKey)
		payload, _, _, st, err := openRulePackAuto(raw, cfg.Advanced.PackVendorPubKey, licenseKey)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "解密失败: " + err.Error()})
			return
		}
		plainMap := map[string]interface{}{"name": payload.Name, "description": payload.Description, "patches": payload.Patches}
		jsonOut, _ := json.MarshalIndent(plainMap, "", "  ")

		exportedFile := ""
		if req.WriteJSON {
			exportedFile = baseName + ".decrypted.json"
			if err := writePackAtomic(filepath.Join(getPackDir(), exportedFile), jsonOut); err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "写出明文 JSON 失败: " + err.Error()})
				return
			}
		}
		var added int64
		var importedTo string
		backupSuffixNote := ""
		if req.ImportToPatches {
			next, n := buildVirtualPatchImportNext(cfg, payload.Patches)
			added = n
			if req.SaveLicenseKey && strings.TrimSpace(req.LicenseKey) != "" {
				next.Advanced.LicenseKey = strings.TrimSpace(req.LicenseKey)
			}
			diskPackName := ""
			if strings.TrimSpace(req.DataB64) == "" && strings.TrimSpace(req.Filename) != "" {
				_, diskPackName, _ = readPackFileSafe(req.Filename)
			}
			if err := a.recoverPackToPlaintextAtomic(next, diskPackName, "解密导出并恢复规则包为明文补丁", req.Force); err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error(), "patches": payload.Patches})
				return
			}
			if diskPackName != "" {
				backupSuffixNote = "，原加密包已备份为 " + diskPackName + ".v1bak（不再重复加载）"
			}
			importedTo = "virtual_patches"
		} else if req.SaveLicenseKey && strings.TrimSpace(req.LicenseKey) != "" {
			next := cloneConfig(cfg)
			next.Advanced.LicenseKey = strings.TrimSpace(req.LicenseKey)
			if _, err := a.applyNewConfig(next); err != nil {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "保存解密密钥失败: " + err.Error()})
				return
			}
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "name": payload.Name, "description": payload.Description,
			"format": st.Format, "encrypted": st.Encrypted, "verified": st.Verified,
			"expired": st.Expired, "machine_mismatch": !st.MachineMatch, "status_note": st.StatusNote,
			"rules": len(payload.Patches), "patches": payload.Patches,
			"plaintext_json": string(jsonOut), "exported_json": exportedFile,
			"imported_to": importedTo, "added": added, "msg": fmt.Sprintf("已解密恢复 %d 条明文规则%s", added, backupSuffixNote),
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
		np, nr, lerr := a.reloadRulePacks()
		if err := a.engine.Apply(a.getConfig()); err != nil {
			lerr = err
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": lerr == nil, "msg": "规则包已移除", "loaded_packs": np, "loaded_rules": nr, "error": lerrStr(lerr)})

	case r.URL.Path == "/api/packs/reload" && r.Method == "POST":
		np, nr, lerr := a.reloadRulePacks()
		jsonResponse(w, 200, map[string]interface{}{"ok": lerr == nil, "loaded_packs": np, "loaded_rules": nr, "error": lerrStr(lerr)})
	default:
		jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "not found"})
	}
}

func effectivePackLicenseKey(cfg *Config, override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	if cfg != nil {
		return strings.TrimSpace(cfg.Advanced.LicenseKey)
	}
	return ""
}

func readPackFileSafe(filename string) ([]byte, string, error) {
	trim := strings.TrimSpace(filename)
	safe := sanitizePackFilename(strings.TrimSuffix(filepath.Base(trim), ".kwafpack")) + ".kwafpack"
	b, err := os.ReadFile(filepath.Join(getPackDir(), safe))
	return b, safe, err
}

func buildVirtualPatchImportNext(cfg *Config, patches []VirtualPatch) (*Config, int64) {
	next := cloneConfig(cfg)
	maxID := int64(1)
	used := map[int64]bool{}
	for _, p := range next.VirtualPatches {
		if p.ID >= maxID {
			maxID = p.ID + 1
		}
		used[p.ID] = true
	}
	var added int64
	for _, p := range patches {
		if p.ID <= 0 || used[p.ID] {
			p.ID = maxID
			maxID++
		}
		used[p.ID] = true
		p.Enabled = true
		if p.Action != "log" {
			p.Action = "block"
		}
		next.VirtualPatches = append(next.VirtualPatches, p)
		added++
	}
	return next, added
}

// recoverPackToPlaintextAtomic 将指定磁盘包转为明文虚拟补丁：若同名 .kwafpack 已在磁盘激活，
// 先原子改名为 .kwafpack.v1bak 并重新加载（避免与原包内 SecRule ID 重复编译冲突），再应用候选配置；
// 若预检或应用失败，自动恢复原 .kwafpack 文件并重新加载，保证线上规则无损回退。
func (a *App) recoverPackToPlaintextAtomic(next *Config, diskPackName, reason string, force bool) error {
	renamed := false
	var packPath string
	if diskPackName != "" {
		packPath = filepath.Join(getPackDir(), diskPackName)
		if _, err := os.Stat(packPath); err == nil {
			if err := os.Rename(packPath, packPath+".v1bak"); err != nil {
				return fmt.Errorf("备份停用原加密包失败: %v", err)
			}
			renamed = true
			_, _, _ = a.reloadRulePacks()
		}
	}
	_, err := a.applyNewConfigPrecheck(next, reason, force)
	if err != nil {
		if renamed {
			_ = os.Rename(packPath+".v1bak", packPath)
			_, _, _ = a.reloadRulePacks()
		}
		return err
	}
	if renamed {
		_, _, _ = a.reloadRulePacks()
	}
	return nil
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
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// cliResolveSecretValue 支持直接传密钥字符串或密钥文件路径（若为已存在文件则读取内容）
func cliResolveSecretValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if b, err := os.ReadFile(v); err == nil && len(b) < 65536 {
		return strings.TrimSpace(string(b))
	}
	return v
}

// RunPackCLI 离线命令行工具入口（开源规则签名、明文查看与 KWPK1 历史加密包解密恢复）：
//
//	kwafd pack-keygen --dir ./keys
//	kwafd pack-rules --in rules.json --out pack.kwafpack --priv keys/vendor_private.key [--name 名称] [--gzip 1]
//	kwafd pack-rules --in rules.json --out pack.kwafpack --priv priv.key --encrypt --key <LicenseKey> [--machine-id ID] [--days N]
//	kwafd unpack-rules --in pack.kwafpack [--pub keys/vendor_public.key] [--key <LicenseKey>] [--out plain.json]
//	kwafd decrypt-pack --in old.kwafpack --key <LicenseKey> [--pub vendor_public.key] [--out plain.json]
func RunPackCLI(args []string) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	cmd := args[0]
	if cmd != "pack-keygen" && cmd != "pack-rules" && cmd != "unpack-rules" && cmd != "decrypt-pack" {
		return false, 0
	}
	flags := map[string]string{}
	for i := 1; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") {
			k := strings.TrimPrefix(args[i], "--")
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				flags[k] = args[i+1]
				i++
			} else {
				flags[k] = "1"
			}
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
		fmt.Println("Ed25519 规则签名密钥对已生成（用于给开源规则包做防篡改签名）")
		fmt.Println("公钥（填入 KWAF 面板规则包设置的 pack_vendor_pubkey）:")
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
			fmt.Fprintln(os.Stderr, "读取规则 JSON 失败:", rerr)
			return true, 1
		}
		payload, rerr := parsePlainRuleJSON(plainB)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "规则 JSON 解析失败:", rerr)
			return true, 1
		}
		if n := flags["name"]; n != "" {
			payload.Name = n
		}
		legacyEncrypt := flags["encrypt"] == "1" || flags["encrypt"] == "true" || flags["legacy-encrypt"] == "1"
		if legacyEncrypt {
			key := cliResolveSecretValue(firstNonEmpty(flags["key"], flags["license-key"]))
			days := atoiDefault(flags["days"], 0)
			blob, err := CreateEncryptedRulePack(payload, key, privRaw, flags["machine-id"], days)
			if err != nil {
				fmt.Fprintln(os.Stderr, "KWPK1 兼容加密打包失败:", err)
				return true, 1
			}
			if err := os.WriteFile(outPath, blob, 0644); err != nil {
				fmt.Fprintln(os.Stderr, "写出文件失败:", err)
				return true, 1
			}
			fmt.Printf("已生成 KWPK1 兼容加密规则包 %s（%d 条规则，AES-256-GCM 加密，大小=%d 字节；仅用于旧格式兼容，默认推荐 KWPK2）\n", outPath, len(payload.Patches), len(blob))
			return true, 0
		}
		if payload.Description == "" {
			payload.Description = "KWAF 开源公开规则包（Ed25519 签名防篡改，内容完全公开）"
		}
		useGzip := flags["gzip"] == "1" || flags["gzip"] == "true"
		blob, err := CreateRulePack(payload, privRaw, useGzip)
		if err != nil {
			fmt.Fprintln(os.Stderr, "打包签名失败:", err)
			return true, 1
		}
		if err := os.WriteFile(outPath, blob, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "写出文件失败:", err)
			return true, 1
		}
		fmt.Printf("已生成开源签名规则包 %s（%d 条规则，内容公开透明无加密，gzip=%v，大小=%d 字节）\n", outPath, len(payload.Patches), useGzip, len(blob))
		return true, 0
	case "decrypt-pack", "unpack-rules":
		data, err := os.ReadFile(flags["in"])
		if err != nil {
			fmt.Fprintln(os.Stderr, "读取失败:", err)
			return true, 1
		}
		// KWPK1 历史加密包：用 LicenseKey 内存解密恢复明文
		if len(data) >= 5 && string(data[:5]) == packMagicV1 {
			key := cliResolveSecretValue(firstNonEmpty(flags["key"], flags["license-key"]))
			pub := cliResolveSecretValue(flags["pub"])
			payload, hdr, st, oerr := OpenEncryptedRulePack(data, key, pub)
			if oerr != nil {
				fmt.Fprintln(os.Stderr, "KWPK1 解密恢复失败:", oerr)
				return true, 1
			}
			plainJSON, _ := json.MarshalIndent(map[string]interface{}{"name": payload.Name, "description": payload.Description, "patches": payload.Patches}, "", "  ")
			if outPath := strings.TrimSpace(flags["out"]); outPath != "" {
				if werr := os.WriteFile(outPath, plainJSON, 0644); werr != nil {
					fmt.Fprintln(os.Stderr, "写出明文 JSON 失败:", werr)
					return true, 1
				}
				fmt.Fprintf(os.Stderr, "已解密恢复 %d 条明文规则到 %s（verified=%v, expired=%v, machine_match=%v）\n", len(payload.Patches), outPath, st.Verified, st.Expired, st.MachineMatch)
			}
			b, _ := json.MarshalIndent(map[string]interface{}{
				"verified": st.Verified, "expired": st.Expired, "machine_match": st.MachineMatch,
				"status_note": st.StatusNote, "format": "KWPK1", "header": hdr, "payload": payload,
			}, "", "  ")
			fmt.Println(string(b))
			return true, 0
		}
		if cmd == "decrypt-pack" {
			fmt.Fprintln(os.Stderr, "该文件不是 KWPK1 加密包；KWPK2/JSON 本身即为明文公开格式，直接用 --pub 查看即可")
			return true, 1
		}
		pub := flags["pub"]
		if pub != "" {
			if pubB, perr := os.ReadFile(pub); perr == nil {
				pub = strings.TrimSpace(string(pubB))
			}
			payload, hdr, err := OpenRulePack(data, pub)
			if err != nil {
				fmt.Fprintln(os.Stderr, "验签失败:", err)
				return true, 1
			}
			b, _ := json.MarshalIndent(map[string]interface{}{"verified": true, "header": hdr, "payload": payload}, "", "  ")
			fmt.Println(string(b))
			return true, 0
		}
		// 未指定公钥：明文公开格式，直接读取内容并提示未做签名校验
		if len(data) >= 9 && string(data[:5]) == packMagicV2 {
			hlen := binary.BigEndian.Uint32(data[5:9])
			if int(9+hlen) <= len(data) {
				var hdr packHeader
				if json.Unmarshal(data[9:9+hlen], &hdr) == nil {
					var rawPlain []byte
					if hdr.Encoding == "gzip" {
						if gr, err := gzip.NewReader(bytes.NewReader(data[9+hlen:])); err == nil {
							rawPlain, _ = io.ReadAll(gr)
							gr.Close()
						}
					} else {
						rawPlain = data[9+hlen:]
					}
					var payload packPayload
					if json.Unmarshal(rawPlain, &payload) == nil {
						fmt.Fprintln(os.Stderr, "提示：未提供 --pub 公钥，以下为未验签的明文内容展示")
						b, _ := json.MarshalIndent(map[string]interface{}{"verified": false, "header": hdr, "payload": payload}, "", "  ")
						fmt.Println(string(b))
						return true, 0
					}
				}
			}
		}
		fmt.Fprintln(os.Stderr, "无法解析规则包明文内容（请确认是 KWPK2 格式）")
		return true, 1
	}
	return false, 0
}
