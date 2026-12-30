# KWAF 社区规则包仓库规范与签名发布流水线

本目录存放由社区贡献、经自动门禁验证并由官方 Ed25519 私钥签名的开源规则包。与闭源 WAF 不同，KWAF 规则包采用 **KWPK2 纯签名、不加密、不绑定机器、不过期** 格式：任何人都能直接查看完整 SecLang 规则明文。

## 目录结构

```
community-rulepacks/
  <pack-slug>/            # 小写字母、数字与中划线，例如 cn-cms-core
    pack.json             # 标准规则定义（KWAF packPayload 格式）
    samples.json          # 攻击正样本 + 正常业务反样本（强制门禁）
  keys/                   # 可存放公开验签公钥说明（不存任何私钥）
```

## `pack.json` 格式

```json
{
  "pack_id": "my-cms-defense",
  "name": "某某 CMS 专杀规则包",
  "version": "1.0.0",
  "description": "覆盖范围与使用说明",
  "patches": [
    {
      "id": 1950001,
      "name": "某组件未授权 RCE",
      "cve": "CVE-2026-XXXX",
      "cms": "SomeCMS",
      "severity": "high",
      "enabled": true,
      "action": "block",
      "rule": "SecRule REQUEST_URI \"@beginsWith /vuln.php\" \"id:1950001,phase:1,deny,status:403,log,msg:'Example RCE'\""
    }
  ]
}
```

规则编写硬约束：
1. 仅允许 `SecRule` / `SecAction` 指令（可含 `chain` 多行链），禁止 `SecRuleEngine`、`Include`、文件写入类控制指令；单条补丁字符串不超过 16KB。
2. **规则 ID 必须使用社区保留段 `[1000000, 2000000)`**（即 7 位数 1xxxxxx 中 `10xxxxx–19xxxxx` 区间），避免与 OWASP CRS（9xxxxx）和用户自定义虚拟补丁冲突。同一个规则包内规则 ID 不得重复出现在不同补丁中。
3. 拦截规则必须显式带 `log` 与 `msg:'...'`，便于误报溯源；仅采集正文的辅助规则用 `pass,nolog,ctl:forceRequestBodyVariable=On` 且不要单独作为补丁项，合并进对应主补丁字符串即可。
4. 禁止简单粗暴的 `SecRule ARGS "@rx ."` 等无边界通配，所有正则需限定特征位置、参数名或方法，降低误报。

## `samples.json` 门禁规范

- `positive`：至少 1 条攻击样本；**包内每个非辅助规则 ID 都必须至少有一条 `expect_rule` 等于该 ID 的正样本**，且回放时必须真实被拦截并命中该规则 ID。
- `negative`：至少 3 条正常业务请求样本（建议 10 条以上，覆盖正常 URL 参数、登录表单、搜索关键词、正常上传、JSON/文本正文等）。门禁要求 **0 条被拦截**。

## CI 验证与签名发布

工作流：`.github/workflows/rulepack-ci.yml`

1. PR 阶段（无需任何密钥）：
   - 运行 `python build/build_community_packs.py --verify-only`，在 Coraza v3.3.0 引擎中编译包规则并逐条回放正/反样本。
   - 额外在 CI 临时目录生成一次性 Ed25519 密钥对，完整演练 `pack-rules` 签名 → `unpack-rules` 公钥验签 → 规则数一致性核对，确保打包脚本本身始终可用。
2. 合入 `main`（或手动触发 `publish=true`）：
   - 使用 GitHub Secrets 中的 `KWAF_PACK_ED25519_PRIVATE_KEY`（Go `ed25519.PrivateKey` 64 字节的 base64 编码）签名生成 `<slug>.kwafpack`。
   - 自动生成 `index.json`（含每条规则包的 SHA-256、大小、版本、规则数）与 `vendor_public.key` 公钥文件，并上传到固定滚动 Release 标签 `community-packs-latest`（不触发 `v*` 核心发版工作流）。

## 站长如何导入签名规则包

方式一：命令行下载 `.kwafpack` 并通过本机 UDS 导入（核心自动用 `pack_vendor_pubkey` 做 Ed25519 验签）：

```bash
mkdir -p /tmp/kwaf-packs && cd /tmp/kwaf-packs
curl -fLO https://github.com/cocode-kumastudio/KWAF/releases/download/community-packs-latest/cn-cms-core.kwafpack
curl -fLO https://github.com/cocode-kumastudio/KWAF/releases/download/community-packs-latest/vendor_public.key
# 将公钥写入配置（或在面板「规则包公钥」中粘贴 vendor_public.key 内容保存）
python3 - <<'PY'
import base64, http.client, json, socket

class U(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost")
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect("/run/kwaf/kwafd.sock")

raw = open("cn-cms-core.kwafpack", "rb").read()
u = U()
body = json.dumps({"filename": "cn-cms-core.kwafpack", "data_base64": base64.b64encode(raw).decode()})
u.request("POST", "/api/packs/import", body=body, headers={"Content-Type": "application/json"})
r = u.getresponse()
print(r.status, r.read().decode())
PY
```

方式二：在宝塔 KWAF 面板「规则与补丁 → 规则包管理」中选择下载好的 `.kwafpack` 文件上传导入（导入前核心自动验签，验签失败拒绝加载；导入后可用「查看明文」审计完整 SecLang）。

> 首次使用官方签名包前，请先从 Release `community-packs-latest` 下载 `vendor_public.key`，在面板「规则包公钥」中填入该公钥。公钥对应的私钥只保存在仓库维护者的 GitHub Secrets 中。
