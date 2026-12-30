package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func v1TestPatches() []VirtualPatch {
	return []VirtualPatch{
		{ID: 9528001, Name: "KWPK1测试规则A", Action: "block", Severity: "high", Enabled: true,
			Rule: `SecRule REQUEST_URI "@contains kwaf_v1_recover_a" "id:9528001,phase:1,deny,status:403"`},
		{ID: 9528002, Name: "KWPK1测试规则B", Action: "block", Severity: "medium", Enabled: true,
			Rule: `SecRule ARGS:q "@contains kwaf_v1_recover_b" "id:9528002,phase:2,deny,status:403"`},
	}
}

func newV1KeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, base64.StdEncoding.EncodeToString(pub)
}

// sealV1CustomForTest 允许指定过期时间与绑定机器码生成 KWPK1，验证恢复模式不被过期/换机卡死
func sealV1CustomForTest(t *testing.T, payload packPayload, licenseKey string, priv ed25519.PrivateKey, machineID string, expiresAt int64) []byte {
	t.Helper()
	plain, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)
	key := hkdfSHA256([]byte(licenseKey), salt, []byte("kwaf-pack-aes-256-gcm"), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, _ := cipher.NewGCM(block)
	ct := gcm.Seal(nil, nonce, plain, nil)
	cipherBlob := append(append([]byte{}, nonce...), ct...)
	h := packHeaderV1{
		Version: 1, PackID: hex.EncodeToString(salt[:6]), Name: payload.Name,
		IssuedAt: time.Now().Add(-48 * time.Hour).Unix(), ExpiresAt: expiresAt,
		MachineID: machineID, Salt: hex.EncodeToString(salt),
	}
	h.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, packV1SigningDigest(h, cipherBlob)))
	hb, _ := json.Marshal(h)
	out := new(bytes.Buffer)
	out.WriteString(packMagicV1)
	_ = binary.Write(out, binary.BigEndian, uint32(len(hb)))
	out.Write(hb)
	out.Write(cipherBlob)
	return out.Bytes()
}

func TestKWPK1RoundTripAndTamperAndExpiredRecovery(t *testing.T) {
	_, priv, pubB64 := newV1KeyPair(t)
	payload := packPayload{Name: "测试商业规则包", Description: "v1 test", Patches: v1TestPatches()}
	key := "MySecretLicenseKey-2026"

	blob, err := CreateEncryptedRulePack(payload, key, priv, "", 30)
	if err != nil {
		t.Fatalf("CreateEncryptedRulePack failed: %v", err)
	}
	// 默认 KWPK2 的 OpenRulePack 仍明确拒绝 KWPK1（默认格式未被改动）
	if _, _, err := OpenRulePack(blob, pubB64); err == nil {
		t.Fatal("OpenRulePack(KWPK2-only) must not accept KWPK1 bytes")
	}

	got, hdr, st, err := OpenEncryptedRulePack(blob, key, pubB64)
	if err != nil {
		t.Fatalf("OpenEncryptedRulePack failed: %v", err)
	}
	if !st.Verified || st.Expired || !st.MachineMatch || !st.Encrypted || st.Format != "KWPK1" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if hdr.Version != 1 || got.Name != payload.Name || len(got.Patches) != 2 {
		t.Fatalf("payload mismatch: %+v", hdr)
	}

	// 错误密钥必须失败（即使不填公钥，AES-GCM 认证标签也会拒绝）
	if _, _, _, err := OpenEncryptedRulePack(blob, "wrong-key-123456", ""); err == nil {
		t.Fatal("wrong LicenseKey must fail decryption")
	}
	if _, _, _, err := OpenEncryptedRulePack(blob, key, pubB64); err != nil {
		t.Fatalf("key sanity re-check failed: %v", err)
	}

	// 篡改密文最后 1 字节：提供公钥时 Ed25519 直接拦截；未提供公钥时 AES-GCM 拦截
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, _, _, err := OpenEncryptedRulePack(tampered, key, pubB64); err == nil {
		t.Fatal("tampered ciphertext must fail Ed25519 signature verification")
	}
	if _, _, _, err := OpenEncryptedRulePack(tampered, key, ""); err == nil {
		t.Fatal("tampered ciphertext must fail AES-GCM authentication")
	}

	// 已过期 + 绑定其他机器的旧包：恢复模式下必须解开并如实标记
	expiredBlob := sealV1CustomForTest(t, payload, key, priv, "other-machine-id-0001", time.Now().Add(-24*time.Hour).Unix())
	got2, _, st2, err := OpenEncryptedRulePack(expiredBlob, key, pubB64)
	if err != nil {
		t.Fatalf("expired/machine-bound pack should still decrypt for recovery: %v", err)
	}
	if !st2.Expired || st2.MachineMatch || len(got2.Patches) != 2 || st2.StatusNote == "" {
		t.Fatalf("expired/mismatch flags not reported correctly: %+v", st2)
	}
}

func TestKWPK1AdminImportViewAndDecryptRecover(t *testing.T) {
	_, priv, pubB64 := newV1KeyPair(t)
	a := newOpenPolicyTestApp(t)

	dir := t.TempDir()
	prevDir, _ := packDirPath.Load().(string)
	packDirPath.Store(dir)
	t.Cleanup(func() { packDirPath.Store(prevDir) })

	cfg := a.getConfig()
	next := cloneConfig(cfg)
	next.Advanced.PackVendorPubKey = pubB64
	if _, err := a.applyNewConfig(next); err != nil {
		t.Fatalf("set vendor pubkey failed: %v", err)
	}

	payload := packPayload{Name: "旧加密包恢复演示", Patches: v1TestPatches()}
	blob, err := CreateEncryptedRulePack(payload, "Rec0verKey!123", priv, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(blob)

	// 1. 不带 LicenseKey 导入 KWPK1：必须明确提示需要 LicenseKey
	body, _ := json.Marshal(map[string]interface{}{"filename": "legacy.kwafpack", "data_base64": b64})
	rec := httptest.NewRecorder()
	a.handleLicensePackAdmin(rec, httptest.NewRequest("POST", "/api/packs/import", bytes.NewReader(body)))
	var res map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if ok, _ := res["ok"].(bool); ok || !strings.Contains(lerrStrOrEmpty(res), "LicenseKey") {
		t.Fatalf("expected LicenseKey-required error, got: %s", rec.Body.String())
	}

	// 2. 带 LicenseKey 导入激活（作为包激活）：成功后内存解密进 packPatchStore，且密钥已持久化供重启加载
	body, _ = json.Marshal(map[string]interface{}{"filename": "legacy.kwafpack", "data_base64": b64, "license_key": "Rec0verKey!123"})
	rec = httptest.NewRecorder()
	a.handleLicensePackAdmin(rec, httptest.NewRequest("POST", "/api/packs/import", bytes.NewReader(body)))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("KWPK1 active import failed: %s", rec.Body.String())
	}
	if a.getConfig().Advanced.LicenseKey != "Rec0verKey!123" {
		t.Fatal("active KWPK1 import should persist LicenseKey for reload on restart")
	}
	if pv := packPatchStore.Load(); pv == nil || len(pv.([]VirtualPatch)) != 2 {
		t.Fatalf("packPatchStore should contain 2 decrypted rules: %#v", packPatchStore.Load())
	}

	// 重载全部包（含磁盘密文包内存解密）成功
	if np, nr, err := a.reloadRulePacks(); err != nil || np != 1 || nr != 2 {
		t.Fatalf("reloadRulePacks with KWPK1 failed: np=%d nr=%d err=%v", np, nr, err)
	}

	// /api/packs/view 无需重复传密钥（走已保存密钥）查看明文
	rec = httptest.NewRecorder()
	a.handleLicensePackAdmin(rec, httptest.NewRequest("POST", "/api/packs/view", strings.NewReader(`{"filename":"legacy.kwafpack"}`)))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if ok, _ := res["ok"].(bool); !ok || res["format"] != "KWPK1" || res["encrypted"] != true {
		t.Fatalf("/api/packs/view KWPK1 failed: %s", rec.Body.String())
	}

	// /api/license/status 状态完整
	rec = httptest.NewRecorder()
	a.handleLicensePackAdmin(rec, httptest.NewRequest("GET", "/api/license/status", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["license_key_set"] != true || res["legacy_kwpack_v1"] != true || res["machine_id"] == "" {
		t.Fatalf("/api/license/status missing KWPK1 status fields: %s", rec.Body.String())
	}

	// 3. /api/packs/decrypt_export：直接传本地 data_base64（不写 .kwafpack）恢复为明文补丁 + 导出 JSON
	patches2 := v1TestPatches()
	patches2[0].ID = 9528003
	patches2[0].Rule = `SecRule REQUEST_URI "@contains kwaf_v1_recover_c" "id:9528003,phase:1,deny,status:403"`
	patches2[1].ID = 9528004
	patches2[1].Rule = `SecRule ARGS:q "@contains kwaf_v1_recover_d" "id:9528004,phase:2,deny,status:403"`
	blob2 := sealV1CustomForTest(t, packPayload{Name: "仅导出不入库包", Patches: patches2}, "DirectExportKey99", priv, "some-other-machine", time.Now().Add(-time.Hour).Unix())
	body, _ = json.Marshal(map[string]interface{}{
		"filename": "uploaded_v1.kwafpack", "data_base64": base64.StdEncoding.EncodeToString(blob2),
		"license_key": "DirectExportKey99", "import_to_patches": true, "write_json": true, "force": true,
	})
	rec = httptest.NewRecorder()
	a.handleLicensePackAdmin(rec, httptest.NewRequest("POST", "/api/packs/decrypt_export", bytes.NewReader(body)))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("decrypt_export failed: %s", rec.Body.String())
	}
	if res["expired"] != true || res["machine_mismatch"] != true || res["imported_to"] != "virtual_patches" {
		t.Fatalf("decrypt_export flags/import target wrong: %s", rec.Body.String())
	}
	exported := res["exported_json"].(string)
	savedB, err := os.ReadFile(filepath.Join(dir, exported))
	if err != nil {
		t.Fatalf("decrypted json backup not written: %v", err)
	}
	if _, err := parsePlainRuleJSON(savedB); err != nil {
		t.Fatalf("decrypted json backup is not valid plain rules JSON: %v", err)
	}
	found := 0
	for _, p := range a.getConfig().VirtualPatches {
		if strings.Contains(p.Rule, "kwaf_v1_recover_") {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("expected 2 recovered rules in VirtualPatches, got %d", found)
	}

	// 4. 对已激活的 legacy.kwafpack 直接「解密恢复」：同名包应自动备份为 .v1bak 停用，不会与自身 SecRule ID 冲突
	body, _ = json.Marshal(map[string]interface{}{"filename": "legacy.kwafpack", "import_to_patches": true, "write_json": true, "force": true})
	rec = httptest.NewRecorder()
	a.handleLicensePackAdmin(rec, httptest.NewRequest("POST", "/api/packs/decrypt_export", bytes.NewReader(body)))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("recovering active disk pack should dedupe its own .kwafpack: %s", rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "legacy.kwafpack.v1bak")); err != nil {
		t.Fatalf("expected legacy.kwafpack to be renamed to .v1bak backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "legacy.kwafpack")); !os.IsNotExist(err) {
		t.Fatal("original active .kwafpack should no longer be in active glob after recovery")
	}
	// 原包停用后 packPatchStore 不再含旧包规则，避免与刚恢复的 VirtualPatches 重复
	if pv := packPatchStore.Load(); pv != nil && len(pv.([]VirtualPatch)) != 0 {
		t.Fatalf("packPatchStore should be empty after only active pack converted to VirtualPatches: %#v", pv)
	}
}

func lerrStrOrEmpty(m map[string]interface{}) string {
	if s, ok := m["error"].(string); ok {
		return s
	}
	return ""
}

func TestKWPK1CLIDecryptAndEncrypt(t *testing.T) {
	_, priv, pubB64 := newV1KeyPair(t)
	dir := t.TempDir()
	privFile := filepath.Join(dir, "vendor_private.key")
	pubFile := filepath.Join(dir, "vendor_public.key")
	_ = os.WriteFile(privFile, []byte(base64.StdEncoding.EncodeToString(priv)), 0600)
	_ = os.WriteFile(pubFile, []byte(pubB64), 0644)

	rulesJSON := `[{"id":9528101,"name":"CLI恢复规则","action":"block","severity":"high","enabled":true,"rule":"SecRule REQUEST_URI \"@contains cli_kwafpack_v1_test\" \"id:9528101,phase:1,deny,status:403\""}]`
	inJSON := filepath.Join(dir, "in.json")
	_ = os.WriteFile(inJSON, []byte(rulesJSON), 0644)
	v1Out := filepath.Join(dir, "enc.kwafpack")
	plainOut := filepath.Join(dir, "plain.json")

	// pack-rules --encrypt 生成 KWPK1
	handled, rc := RunPackCLI([]string{"pack-rules", "--in", inJSON, "--out", v1Out, "--priv", privFile,
		"--encrypt", "1", "--key", "CLIDecryptKey888", "--days", "7", "--name", "CLI加密包"})
	if !handled || rc != 0 {
		t.Fatalf("CLI pack-rules --encrypt failed: handled=%v rc=%d", handled, rc)
	}
	raw, _ := os.ReadFile(v1Out)
	if string(raw[:5]) != packMagicV1 {
		t.Fatal("CLI --encrypt did not produce KWPK1 magic")
	}

	// decrypt-pack 解密恢复为明文 JSON
	handled, rc = RunPackCLI([]string{"decrypt-pack", "--in", v1Out, "--key", "CLIDecryptKey888", "--pub", pubFile, "--out", plainOut})
	if !handled || rc != 0 {
		t.Fatalf("CLI decrypt-pack failed: handled=%v rc=%d", handled, rc)
	}
	pb, _ := os.ReadFile(plainOut)
	pl, err := parsePlainRuleJSON(pb)
	if err != nil || len(pl.Patches) != 1 || pl.Name != "CLI加密包" {
		t.Fatalf("CLI recovered JSON invalid: err=%v payload=%+v", err, pl)
	}

	// 错误密钥 CLI 退出码必须为 1
	_, rc = RunPackCLI([]string{"decrypt-pack", "--in", v1Out, "--key", "bad-key-000000", "--out", filepath.Join(dir, "bad.json")})
	if rc == 0 {
		t.Fatal("CLI decrypt-pack with wrong key must return non-zero exit code")
	}

	// 兼容 unpack-rules --key 也能解 KWPK1，且写出 sha 正确
	plainOut2 := filepath.Join(dir, "plain2.json")
	_, rc = RunPackCLI([]string{"unpack-rules", "--in", v1Out, "--key", "CLIDecryptKey888", "--pub", pubFile, "--out", plainOut2})
	if rc != 0 {
		t.Fatalf("unpack-rules --key on KWPK1 failed rc=%d", rc)
	}
	sum1 := sha256.Sum256(mustRead(t, plainOut))
	sum2 := sha256.Sum256(mustRead(t, plainOut2))
	if sum1 != sum2 {
		t.Fatal("decrypt-pack and unpack-rules produced different plaintext JSON")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
