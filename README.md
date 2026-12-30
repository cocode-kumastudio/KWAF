# KWAF

![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Version](https://img.shields.io/badge/version-26.4.1-brightgreen.svg)
![Go](https://img.shields.io/badge/Go-1.23-00ADD8.svg)
![OWASP CRS](https://img.shields.io/badge/OWASP%20CRS-4.18.0-orange.svg)

专为宝塔面板用户打造的免费开源 WAF 防火墙：原生集成左侧菜单，一键接入站点。基于 Go + Coraza + OWASP CRS 4.18，支持 SQLi/XSS/RCE 拦截、CC 限流、自动封禁、GeoIP 地域管控、CVE 虚拟补丁与 3D 地球防护大屏。

KWAF 采用「Go 反向代理核心（`kwafd`）+ 宝塔原生 Python 插件」架构：直接接管服务器 80/443 端口，按域名将正常流量转发给 Nginx 站点（回环端口 18080 / 18443），全程热加载规则，无需为每个站点单独配置 Nginx 规则文件。

### HTTPS 证书与 CDN（Cloudflare）兼容

- **公网 443 证书选择**：按 SNI 精确匹配站点证书，其次匹配站点 `server_name` 通配符与证书自身 SAN 通配符（仅单层子域），最后回退到确定性选择的未过期证书。共享同一证书文件的多个站点都会正确注册各自的域名。
- **自动感知证书变更**：每 60 秒自动巡检站点 vhost 中的 `ssl_certificate` 路径与文件变化；在宝塔为站点补配或续签 SSL 证书后，无需重启 KWAF 即可生效。未配置 SSL 的 HTTP-only 站点收到 HTTPS 请求时自动回源到其 HTTP 内部端口（18080），不会串到默认 SSL 站点。
- **回源 SNI 与强制 HTTPS**：回源到本机 Nginx 18443 时始终携带原始访问域名 SNI，确保命中正确的 server 块；端口接管会自动把宝塔「强制 HTTPS」中的 `if ($server_port != 443)` 条件改写为 `$scheme != https`，避免 HTTPS 请求被 301 自跳转死循环（关闭/卸载 KWAF 恢复原配置时同步还原）。
- **Cloudflare SSL 模式**：建议使用 Full (Strict)，并确保源站证书未过期、域名在证书 SAN 范围内（单级子域可由 `*.example.com` 证书覆盖，多级子域如 `a.b.example.com` 需单独签发对应证书）。

## 历史 KWPK1 加密规则包解密恢复（v26.4.1）

为兼容 v0.6.0 时期生成的 `.kwafpack`（`KWPK1`：Ed25519 验签 + HKDF-SHA256 + AES-256-GCM + LicenseKey 解密的旧加密规则包），v26.4.1 恢复了完整的**解密与恢复能力**：

- **面板恢复**：进入「高级防护 → 开源规则包中心」，填写历史 `LicenseKey`（验签公钥 `pack_vendor_pubkey` 已配置则强制验签），即可：
  - 直接导入激活旧加密包（磁盘保留密文，仅内存解密进引擎，重启后自动加载）；
  - 点击「解密恢复」或勾选「恢复为明文补丁」，一键把旧包解成明文规则写入「规则与补丁」列表，并在规则包目录生成 `*.decrypted.json` 备份，从此不再依赖 LicenseKey；
  - 选中本地 `.kwafpack` 点「解密恢复为明文 JSON（仅下载不入库）」，只导出明文文件不改动线上配置。
- **过期/换机可恢复**：旧包即使原有效期已过或绑定的机器码与当前服务器不一致，只要 `LicenseKey` 正确即可解开恢复（界面明确标注 `已过期恢复` / `机器码不一致` 状态，不做永久锁死）。
- **命令行离线恢复与验证**（`kwafd` 内置子命令）：

```bash
# 解密 KWPK1 加密包为明文 JSON（--pub 可选：提供则强制验签，未提供会在输出中标记 verified=false）
kwafd decrypt-pack --in old.kwafpack --key "<LicenseKey>" --pub vendor_public.key --out plain.json

# 同效兼容命令：unpack-rules 也支持 --key 与 --out
kwafd unpack-rules --in old.kwafpack --key keys/license.key --pub keys/vendor_public.key --out plain.json

# 旧格式兼容打包（仅特殊兼容场景；默认新建包仍是 KWPK2 纯签名无加密）
kwafd pack-rules --in plain.json --out old.kwafpack --priv vendor_private.key --encrypt --key "<LicenseKey>" --days 365
```

> 默认安全模型不变：新建规则包默认仍为 **KWPK2 纯 Ed25519 签名（无加密、不绑机、无到期）**，官方 Release 二进制仍为**非混淆可复现构建**（`GARBLE=1` 仅为显式可选编译参数，不影响默认构建哈希）。

## 主要功能

- **Web 攻击防护**：集成 Coraza 引擎与 OWASP CRS 4.18 规则集，覆盖 SQL 注入、XSS、命令执行（RCE）、路径穿越（LFI/RFI）、恶意文件上传、反序列化与常见 CMS 漏洞。
- **CC 频率限制**：按「来源 IP + 域名」令牌桶限速，支持按 `IP + URI` 细分接口防刷，超限返回 429 或自动封禁。
- **登录爆破防护**：监控指定登录接口 POST 请求，支持「HTTP 状态码 + 响应内容关键字」双判定（兼容返回 200 的 CMS）。
- **智能自动封禁**：拦截模式下，单 IP 在设定窗口内触发攻击拦截达到阈值后自动加入临时封禁（默认 60 秒 12 次封 1 小时，可调）。
- **IP / 地域 / 访问控制（ACL）**：
  - IP / CIDR 黑白名单（白名单豁免全部检测）；
  - GeoIP 国家/地区拦截、一键「仅放行中国大陆」；
  - URL 黑/白名单（支持回调路径前缀放行）、自定义 User-Agent 黑名单、内置扫描器 UA 拦截、HTTP 方法管控。
- **CVE / CMS 虚拟补丁**：在线编写 SecLang `SecRule` 规则，内置安全守卫（拒绝 `SecRuleEngine Off`、`Include` 等危险指令）与全量试编译，保存热生效；提供 Log4j JNDI、ThinkPHP RCE、敏感备份文件等快速模板。
- **攻击样本在线演练（沙盒）**：用真实规则引擎评估构造的请求（URI、Header、UA、POST Body、来源 IP），不污染攻击日志、不触发封禁。
- **3D 地球防护大屏**：基于 Three.js 的实时攻击来源地球弧线、常显国界轮廓、地区 Top 10、服务器定位与实时攻击播报。
- **运营报表导出**：攻击日志 CSV、封禁名单 TXT、HTML 安全运营报告与一键复制文本摘要。
- **原生集成体验**：宝塔左侧菜单直达、深色主题自适应、后台非概览页分段式清爽布局。
- **灰度发布与快照自动熔断回滚**：每次配置热更新自动快照 vhost、`nginx.conf` 与核心配置（保留最近 10 份），监控窗口内实时统计上游 5xx 率与 TLS 握手失败增量，超阈值自动恢复配置并 reload；支持实验性策略按 IP 哈希百分比灰度与面板一键手动回滚。
- **TLS 指纹（JA3/JA4）+ PoW 无感反爬**：无损预读 TLS ClientHello 计算 JA3/JA4（支持按 IP 查询与可疑无 GREASE 浏览器特征识别），支持纯内嵌 JS 的 SHA-256 PoW 无感工作量证明挑战与 HMAC 签名 Cookie 放行，无需外部验证码服务。
- **API 参数画像自学习（0day 防护）**：自动归一化 URI 模板、学习正常业务参数的特征分布与字符类别；画像收敛后需同时满足「出现训练期未见危险字符类 + 命中攻击语义正则」双重条件才判异常，大幅降低误报。
- **文件上传深度检测与响应防泄漏**：识别双扩展、空字节、文件名路径穿越、图片魔数与图片马 Polyglot、WebShell 特征与 ZIP 炸弹；响应侧检测身份证（国标校验位）与批量手机号泄露，支持自动脱敏打码或直接拦截。
- **动态蜜饵与蜜饵凭证**：向 HTML 无感注入无状态签名蜜饵链接（24h 自验签）与按时间桶派生的蜜饵账号/密码；正常用户不可见，扫描器或攻击者一旦触碰即封禁并可选低速滴漏泥潭（限并发防自耗）。
- **虚拟补丁工厂**：从近期拦截攻击样本一键泛化生成 SecLang 规则，自动执行 ReDoS 灾难性回溯压测、独立规则盒命中自检、与线上 CRS 合并试编译及历史正常流量误报回放；支持「影子模式（仅记录）→ 转正式拦截」两阶段上线。
- **Cloudflare 源站防漏与 SSL 预检**：严格按 TCP 直连来源判定是否在 Cloudflare 官方回源网段内（防 XFF 伪造绕过），官方 IP 段每 24 小时自动同步（失败保留原段）；证书预检覆盖密钥配对、剩余有效期与 SAN 域名匹配，提前消除 Cloudflare 526 隐患。
- **多服务器联防中心**：无中心服务器的点对点联防，节点间以 HMAC-SHA256 签名同步封禁列表、广播封禁/解封与虚拟补丁。
- **业务连续性三重兜底**：外部看门狗（systemd timer 每 5 秒巡检）在 `kwafd` 崩溃、OOM 被杀或端口失联时自动停进程、还原 Nginx 原配置并交还 80/443，随后以直连模式拉起面板管理面；面板全局横幅与高级防护页提供「一键临时直通 Nginx / 一键恢复防护」；看门狗具备 20 秒启动宽限期、手动重启 45 秒保护标记与连续失败计数，避免误伤正常重启。
- **规则更新正常流量回放预检**：虚拟补丁变更、JSON/KWPK2 规则包导入及 CRS 在线更新在正式切换前，先用最近真实放行的业务流量（最多 10000 条样本环，至少 20 条生效）对比候选规则盒与线上基线规则盒；新增误报率超过阈值（默认 2%，可调 0.1%–50%）即拒绝切换，线上引擎与端口零改动；支持人工核对后一次性强制应用（`skip_precheck_once` 绝不落盘）。
- **搜索引擎蜘蛛双向 DNS 白名单**：对 UA 含百度、Google、Bing、搜狗、360、字节蜘蛛关键字的请求做 PTR 反查官方域名后缀（如 `googlebot.com`、`baidu.com` 等）+ 正向 A/AAAA 解析一致性核验，双向一致才认（正结果缓存 24h、负结果缓存 5min、总超时 3s）；验证通过的蜘蛛自动跳过 PoW 挑战与蜜饵拦截封禁，防止误伤 SEO 收录；非蜘蛛 UA 零 DNS 开销直接跳过，伪造 UA 照样受防护约束。
- **国内常见 CMS 开源专杀规则**：内置 ThinkPHP RCE（`invokefunction` / `_method=__construct` / 模板文件写入等）、`$GLOBALS` 参数覆盖、WordPress `system.multicall` 放大攻击与 `wp-config.php` 备份泄露、DedeCMS `plupload` 上传、PHPUnit `eval-stdin.php`、SQL 备份文件下载等 10 条明文 SecLang 规则（ID `1910001–1910010`），位于 `plugin/kwaf/rules/community/KWAF-CN-CMS.conf`，安装时复制到 `/www/server/kwaf/rules/custom/` 加载，全部规则明文可读、可自行修改。

### v26.0.0 稳定性与运维增强

- **版本号体系**：自 `v26.0.0` 起采用年份主版本号 `26.x.x`（2026 年发布），替代原 `0.6.x` 编号。
- **左侧一级菜单自愈**：安装/修复后开启自愈标记，外部看门狗每 3 分钟检查菜单、路由、SVG 图标与后端 Flask 路由标记；被宝塔升级覆盖丢失时自动重注入并重启面板（不影响网站流量）。用户主动执行 `restore` 或卸载会撤销自愈标记，绝不强行恢复。也可在「全局设置 → 大屏定位与系统维护 → 宝塔左侧菜单集成与自愈」一键修复。
- **面板在线更新 OWASP CRS**：「规则与补丁 → 规则引擎运行状态」直接发起最新版或指定版本 CRS 更新，后台异步下载、执行正常业务流量回放预检并热加载，失败自动回滚原规则目录；面板实时轮询进度与日志尾部。
- **CRS 误报治理面板化**：「全局设置 → 防护与 CC 限速」支持设置 CRS Paranoia Level（1–4，默认仍为 1）与按规则 ID 移除误报 CRS 规则（`SecRuleRemoveById` 仅作用于已加载的 CRS 规则，后加载的自定义规则与虚拟补丁不受影响）。建议先在「观察模式」或「攻击日志」确认具体规则 ID 再排除，不轻易上调 Paranoia Level。
- **可信代理与回源 TLS 面板化**：支持在面板配置 `trusted_proxies`（XFF 真实 IP 信任网段，防伪造 XFF 绕过封禁）、`upstream_ca_file`（自定义回源 CA 证书路径，保存前校验文件存在）与 `upstream_tls_insecure`。
- **阻断日志精确归因**：CRS 异常评分汇总规则（949110/949111/949116）阻断时，事件主 `rule_id` 与拦截原因优先归因到首个实质性攻击规则（如 930130/932130/942100），完整命中列表仍保留在 `rule_ids`，便于快速定位误报来源。

### v26.4.0 误报闭环、性能与生态扩张

- **日志一键精准误报加白**：攻击日志操作列直接点「加白」，支持四种最小作用域——仅当前域名该规则 / 当前域名+路径前缀 / 当前域名+路径+指定参数 / 全局忽略该规则（默认最小作用域，绝不一刀切关闭全站规则）。
- **历史误报回归预检门禁**：加白成功自动把脱敏样本（URL 参数值替换为占位符、敏感表单值打码）存入误报样本库（最多 800 条）；后续虚拟补丁保存、规则包导入、**面板 CRS 在线更新**都会回放这些历史误报样本，一旦候选规则会再次误拦即自动拒绝上线并回滚（可查看/清空样本库）。
- **规则影子模式（Shadow Mode）**：CRS 规则 ID 或任意新建虚拟补丁都可放入「影子观察」——使用独立编译的影子规则盒运行，命中只累计命中次数、独立 IP 数、样本 URI 与观察时长，**绝不拦截线上流量**；支持手动一键转正，或设置自动转正窗口（默认 24h、0 为仅手动），满窗口且通过正常流量 + 历史误报样本 0 误报回放后才自动转正。
- **大 Body 三策略与共享请求体缓存**：超限策略可选 `process_partial`（继续转发仅检前 N KB，默认）/ `reject`（直接返回 HTTP 413）/ `pass_log`（跳过正文检测、完整透传并记录 `body` 策略日志）；底层改为单一 `TeeReader` 请求体缓存流，规则检测、上传查杀、补丁工厂共享同一份前缀，任意次读取与回源重置零重复、零丢字节。
- **SSE 流式与 WebSocket 原生适配**：`text/event-stream` 与 `Content-Length: -1` 响应由标准库立即 flush 实时下发；101 WebSocket 升级双向透传（`metricsResponseWriter` 透传 `http.Hijacker` 与 `Flusher`），并放开流式场景强制 `Accept-Encoding: identity` 限制。
- **站点级回源超时与技术栈规则裁剪**：全局首字节超时默认 120s（10–3600s 可调），单站点可独立覆盖（AI 长推理接口友好）；自动根据 Cookie、URL 后缀、`X-Powered-By`/`Server` 头识别 PHP/Java/.NET/Python/Node.js 技术栈，开启裁剪后通过 `ctl:ruleRemoveByTag`（每条规则仅一个 `ctl` 且置于末级链节）按 Host 移除无关语言专属规则标签，5 分钟巡检识别到栈变化自动重编译。站点列表「调优」按钮可直接设置。
- **无锁热路径与零锁指标曲线**：CC 令牌桶与爆破计数改为 FNV-1a 64 分片锁，封禁检查改 `RWMutex` 读锁快路径 + `atomic` 计数；新增 `127.0.0.1:19190/metrics` Prometheus 端点与 24 小时分钟级检测/回源 P95/P99 曲线面板。
- **Nginx Mirror 旁路零风险接入**：不接管 80/443 也能评估 KWAF——面板选择站点一键注入 `mirror @kwaf_mirror_eval`（含自动备份、`nginx -t` 校验、失败自动回滚、reload 失败回滚与标记块幂等移除），镜像子请求仅回环可达、队列满即丢弃、立即回 204，报告给出预估拦截率、Top 规则与规则一键加白入口。
- **多机主控聚合与策略下发**：在既有 HMAC-SHA256 集群通道上扩展 `/api/cluster/overview`（并发采集各启用节点在线状态、引擎健康、拦截统计、封禁数与 P95/P99，跨机汇总 `total_req/blocked/rate_429` 及 Top IP）和 `/api/cluster/push_policy`（一键下发白名单/黑名单/虚拟补丁/合并去重精准加白及未过期封禁 IP，接收端热加载走灰度保护）。
- **分发与生态**：Release 直接产出内置对应架构 `kwafd` 的宝塔导入 zip（`kwaf-bt-plugin-amd64.zip` / `kwaf-bt-plugin-arm64.zip`）与源码插件包、`install.sh` 及全部 SHA-256；新增通用 Docker / Compose 独立反代镜像（详见 `docs/docker.md`）；新增 `community-rulepacks/` 社区规则包目录规范、Coraza 正反样本门禁与 Ed25519 自动签名滚动发布流水线（`community-packs-latest` Release）。

## 开源透明承诺：可复现构建与纯签名规则包

KWAF 永久免费开源（Apache-2.0），代码、二进制与规则全部公开可审计。自 v0.6.1 起不再采用二进制混淆、规则加密、机器码绑定或许可证有效期限制。

### 1. 默认非混淆可复现构建（Reproducible Build）

- `build/build_secure.sh` 与 GitHub Release 官方预编译二进制统一使用标准 Go 工具链非混淆构建：
  `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid="`。
- 官方 Release 工作流会对同一源码连续构建两次并执行 `cmp -s` 字节一致性断言，同时发布 `BUILD_INFO.txt`（记录 Go 版本、参数与 SHA-256）和每个二进制的 `.sha256` 校验文件。

用户自行验证官方二进制与源码一致（Linux，Go 版本以 Release 的 `BUILD_INFO.txt` 标注为准）：

```bash
go version  # 确认与 BUILD_INFO.txt 中的 Go 工具链版本完全一致
git clone https://github.com/cocode-kumastudio/KWAF.git && cd KWAF
git checkout v26.4.0
(cd kwafd && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o ../kwafd-self .)
sha256sum kwafd-self
curl -sSLO https://github.com/cocode-kumastudio/KWAF/releases/download/v26.4.0/kwafd-linux-amd64.sha256
cat kwafd-linux-amd64.sha256   # 与上面自行编译得到的 SHA-256 完全一致
```

> 提示：若需特殊闭源二次分发，仍可显式运行 `GARBLE=1 INSTALL_GARBLE=1 bash build/build_secure.sh` 启用 garble 混淆，但这不属于官方默认构建方式。

### 2. 纯签名开源规则包（KWPK2）与明文 JSON 导入

- `.kwafpack` 二进制格式（`KWPK2`）：`KWPK2`（5 字节魔数）+ 4 字节大端头长度 + JSON 头（`version=2`、`pack_id`、`name`、`issued_at`、`encoding`(`plain`/`gzip`)、`sig`）+ 正文（明文 JSON 或确定性 gzip 压缩的 JSON）。
- **只做 Ed25519 数字签名防供应链篡改**（摘要为 `SHA256(canonicalHeader(sig="") || bodyBlob)`，严格使用面板配置的 `pack_vendor_pubkey` 验签）：**不加密、不绑定机器码、不设到期时间**。
- **100% 可审计**：导入后可在「高级防护 → 开源规则包中心」点击「查看明文」审阅包内全部 SecLang 规则；也可直接导入 `.json` 明文规则文件，规则会写入常规「虚拟补丁」列表，支持逐条启停、编辑与删除。
- 所有规则包与 JSON 导入在生效前均自动执行规则编译校验与正常流量回放预检。

离线签发与查看命令：

```bash
# 1. 生成规则签名 Ed25519 密钥对（vendor_public.key 公钥填入面板，vendor_private.key 私钥离线保管）
./kwafd pack-keygen --dir ./keys

# 2. 签发规则包（rules.json 为 VirtualPatch 数组或 {"name":"...","patches":[...]} 对象；--gzip 1 可选压缩）
./kwafd pack-rules --in rules.json --out pack.kwafpack \
  --priv ./keys/vendor_private.key --name "社区公开规则包" --gzip 1

# 3. 强制验签并查看包内全部明文规则
./kwafd unpack-rules --in pack.kwafpack --pub ./keys/vendor_public.key

# 4. 不提供公钥也可直接读取明文（stderr 明确提示「未验签」）
./kwafd unpack-rules --in pack.kwafpack
```

## 默认安全防护设计

- **两种站点模式**：`block`（拦截模式，默认，新接入站点推荐）与 `observe`（观察模式，只记录不拦截）。
- **Nginx 配置备份与自动回滚**：开启防护前自动备份站点原配置；任何 `nginx -t` 校验失败自动恢复原配置，避免网站失联。
- **一键应急恢复与临时直通**：在「全局设置 → 守护进程与系统维护」点击「一键应急关闭并恢复 Nginx」立即交还 80/443 并从备份还原配置；日常排查时也可点击顶部横幅或「高级防护」页的「临时直通 Nginx」开关，面板保持可用且不会被后台端口同步逻辑抢回端口。外部看门狗在进程异常退出且非手动直连时自动执行应急恢复。
- **安全卸载**：「卸载 KWAF」需手动输入口令 `确认卸载`；先同步恢复 Nginx 原配置并确认成功后，再由独立后台脚本清理系统服务、菜单、插件与程序目录，**不影响宝塔面板、网站文件与数据库**。
- **管理面安全**：核心守护进程仅监听 Unix Socket（`/run/kwaf/kwafd.sock`），校验对端进程 UID（`SO_PEERCRED`）并做文件权限隔离；插件侧接口带 CSRF Token 校验。
- **真实来源 IP**：基于 `trusted_proxies` 可信代理白名单（默认 `127.0.0.0/8`、`::1/128`），从右向左解析 `X-Forwarded-For`，不可信来源伪造 XFF 头会被忽略。

## 目录结构

```text
kwafd/                 # Go 核心守护进程（反向代理、Coraza 引擎、ACL、CC/爆破/自动封禁、GeoIP、管理 API）
plugin/kwaf/           # 宝塔面板原生插件
  ├── kwaf_main.py     # 后端接口（封装 Unix Socket 管理 API、站点开关、配置保存、导出与卸载）
  ├── kwaf_menu.py     # 宝塔菜单/路由注入、升级自愈与还原脚本
  ├── kwaf_ui.html     # 管理后台单页界面
  ├── templates/       # 宝塔路由渲染模板入口
  ├── static/          # 大屏与前端静态资源（Three.js、地球数据、asset_loader）
  ├── kwaf.sh          # 终端管理入口脚本（安装为 /usr/bin/kwaf，类 bt 编号菜单 + 子命令分发）
  ├── rules/community/ # 开源国内 CMS 专杀 SecLang 规则（安装至 rules/custom/）
  ├── scripts/         # kwaf 子命令脚本与外部看门狗（watchdog.sh / install_watchdog.sh 等）
  ├── install.sh       # 插件安装后初始化脚本（含 CLI 与 /usr/bin/kwaf 软链接安装）
  └── uninstall.sh     # 安全卸载脚本（同步清理 /usr/bin/kwaf）
assets_build/          # 3D 地球地图数据与生成脚本（Natural Earth，公有领域 CC0）
build/                 # 版本一致性校验、插件单测与默认非混淆可复现构建脚本（build_secure.sh）
.github/workflows/     # GitHub Actions CI（版本/资源校验、go vet、go test -race、JS/Shell 语法检查）
Makefile               # 构建、测试、校验、打包命令
```

## 构建与本地校验

环境要求：Go `1.23.10+`、Python `3.10+`、（可选）Node.js 用于 JS 语法检查。

```bash
# 运行完整静态校验（版本一致性、前端资源一致性、Python/Shell 语法）
make verify

# 编译守护进程到 build/kwafd 并运行测试（含 -race 竞态检测）
make build
make secure-build   # 默认非混淆可复现构建（输出 build/dist/；仅 GARBLE=1 时启用混淆）
make test

# 打包宝塔插件离线安装包（输出 build/kwaf-<版本>.zip）
make package
```

## 部署安装（Ubuntu / Debian + 宝塔面板）

### 方式一：一行命令在线安装（推荐，和宝塔一样简单）

在服务器 SSH 终端（root 用户）直接执行：

```bash
curl -sSO https://raw.githubusercontent.com/cocode-kumastudio/KWAF/main/install.sh && bash install.sh
```

如果服务器在国内、访问 GitHub 较慢，可用加速前缀执行：

```bash
curl -sSO https://raw.githubusercontent.com/cocode-kumastudio/KWAF/main/install.sh && GH_PROXY=https://ghfast.top bash install.sh
```

安装脚本会自动完成：
1. 下载官方 GitHub Release 预编译静态二进制（无需在服务器安装 Go；若下载失败自动回退临时工具链源码编译）；
2. 下载安装 OWASP CRS 4.18.0 规则库（已存在则保留你的自定义规则）与 DB-IP GeoIP 归属地数据库；
3. 注册并启动 `kwafd` 系统服务，安装宝塔左侧「KWAF」原生菜单插件与终端管理命令 `kwaf`；
4. **默认不会抢占 80/443 端口**，安装完成后现有网站照常运行。登录宝塔面板进入「KWAF → 站点防护」点击开启防护即可接管（默认拦截模式，怕误伤可先选观察模式）。

**再次执行同一行命令即为安全升级**：自动备份旧二进制与插件目录、保留 `config.json` 和站点配置与业务数据。常用参数：

```bash
bash install.sh --version v26.4.0       # 指定安装某个版本
bash install.sh --build                # 强制从源码编译
bash install.sh --takeover example.com # 安装后直接接管指定站点（可多次指定）
```

### 方式三：宝塔「导入插件」zip 包安装（内置 kwafd 预编译核心）

Release 页面提供 `kwaf-bt-plugin-amd64.zip` 与 `kwaf-bt-plugin-arm64.zip`（内部顶层目录 `kwaf/`，已按 CPU 架构打入静态 `kwafd`）：

1. 根据服务器架构下载对应 zip 和 `.sha256`，`sha256sum -c` 核对后，在宝塔面板「软件商店 → 第三方应用/导入插件」直接上传 zip。
2. 安装时会自动把包内 `kwafd` 原子安装到 `/www/server/kwaf/kwafd`、首次拉取 OWASP CRS 4.18.0、注册并启动 `kwafd.service`、安装外部看门狗并注入左侧「KWAF」菜单。
3. 导入后默认不抢占 80/443 端口；也可先在面板「误报与优化 → Mirror 旁路评估」中一键给指定站点挂 Nginx mirror 做零风险试跑，确认拦截率后再到「站点防护」正式接管。

### 方式四：Docker / Docker Compose 通用反代部署（不限宝塔）

仓库根目录已内置多阶段 `Dockerfile`、`docker-compose.yml` 与 `docker/entrypoint.py`。容器内 `kwafd` 直接监听 80/443 做独立反代（不改写外部 Nginx），默认先以 `observe` 观察模式保护 `UPSTREAM_HTTP` 上游：

```bash
UPSTREAM_HTTP=http://host.docker.internal:8080 SITE_DOMAINS=example.com MODE=observe docker compose up -d --build
```

完整环境变量、HTTPS 证书挂载与 SSH 隧道安全管理说明见 [`docs/docker.md`](docs/docker.md)。

### 社区签名规则包自动流水线

社区规则包统一放在 `community-rulepacks/<slug>/`（`pack.json` + `samples.json` 正/反样本，规则 ID 使用社区保留段 `[1000000, 2000000)`）。PR 自动在 Coraza 引擎中验证正样本全命中、反样本零误报，并用临时密钥演练签名验签；合入 `main` 后使用维护者密钥 Ed25519 签名并发布到滚动 Release `community-packs-latest`。规范详见 [`community-rulepacks/README.md`](community-rulepacks/README.md)。

### 方式二：手动从源码部署

源码仓库不包含编译后的二进制、OWASP CRS 规则包与 GeoIP 数据库（也可直接下载 GitHub Releases 预编译静态二进制），按以下步骤在服务器上部署：

```bash
# 1. 编译 Linux amd64 静态二进制（在服务器上安装 golang-go 或交叉编译上传均可）
cd kwafd
go build -o kwafd .
cd ..
mkdir -p /www/server/kwaf
install -m 755 kwafd/kwafd /www/server/kwaf/kwafd

# 2. 安装 OWASP CRS 4.18.0 到 /www/server/kwaf/crs
mkdir -p /tmp/crs-install && cd /tmp/crs-install
curl -fL -o crs.tar.gz https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.18.0.tar.gz
tar -xzf crs.tar.gz
mkdir -p /www/server/kwaf/crs
cp -a coreruleset-4.18.0/. /www/server/kwaf/crs/
cp -n /www/server/kwaf/crs/crs-setup.conf.example /www/server/kwaf/crs/crs-setup.conf

# 3. 下载 DB-IP City Lite GeoIP 数据库（CC BY 4.0，按月更新）
mkdir -p /www/server/kwaf/geoip
MONTH=$(date +%Y-%m)
curl -fL -o /www/server/kwaf/geoip/dbip-city-lite.mmdb.gz \
  "https://download.db-ip.com/free/dbip-city-lite-${MONTH}.mmdb.gz"
gunzip -f /www/server/kwaf/geoip/dbip-city-lite.mmdb.gz

# 4. 创建 systemd 服务
cat > /etc/systemd/system/kwafd.service <<'EOF'
[Unit]
Description=KWAF Core WAF Service
After=network.target

[Service]
Type=simple
ExecStart=/www/server/kwaf/kwafd
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

# 5. 安装宝塔插件并启动核心服务
mkdir -p /www/server/panel/plugin/kwaf
cp -a plugin/kwaf/. /www/server/panel/plugin/kwaf/
chmod 755 /www/server/panel/plugin/kwaf/install.sh /www/server/panel/plugin/kwaf/uninstall.sh
bash /www/server/panel/plugin/kwaf/install.sh

systemctl daemon-reload
systemctl enable --now kwafd
systemctl status kwafd
```

部署完成后，登录宝塔面板左侧点击 **KWAF** 进入后台：
1. 在「站点防护」中开启需要防护的网站（默认即为拦截模式，也可先切观察模式观察误报）；
2. 核心服务会自动备份 Nginx 站点配置、将原站点改写到回环端口并接管 80/443；
3. 可在「全局设置」中配置 CC 阈值、自动封禁策略或下载 GeoIP 地域策略。

> 提示：如果域名使用了 Cloudflare 等 CDN，请在开启防护前确认回源架构；若 `kwafd` 只收到来自 CDN 节点的连接，需将对应 CDN 网段加入 `config.json` 的 `trusted_proxies` 以正确还原访客真实 IP。

## 终端命令行管理（`kwaf`）

与宝塔 `bt` 命令一致：安装插件后，在服务器 SSH 终端直接输入 `kwaf` 即可弹出交互菜单；输入编号回车就会执行 `scripts/` 下对应的 `.sh` 脚本，也可以直接用 `kwaf <子命令>` 一步执行。

```bash
kwaf                 # 打开编号菜单（q 退出）
kwaf help            # 查看命令帮助
```

| 快捷命令（或编号） | 实际调用的脚本 | 功能 |
| --- | --- | --- |
| `kwaf status` / `kwaf 1` | `scripts/status.sh` | 查看服务状态、引擎健康、CRS 版本、站点模式与封禁数 |
| `kwaf restart` / `kwaf 2` | `scripts/restart.sh` | 重启核心服务并做健康检查 |
| `kwaf start` / `kwaf 3` | `scripts/start.sh` | 启动核心服务 |
| `kwaf stop` / `kwaf 4` | `scripts/stop.sh` | 安全停止（先交还 80/443 端口再停服务，防止网站断连） |
| `kwaf emergency` / `kwaf 5` | `scripts/emergency.sh` | 一键应急关闭防护并恢复 Nginx 原配置直连 |
| `kwaf reconcile` / `kwaf 6` | `scripts/reconcile.sh` | 同步新站点端口 / 恢复 80、443 接管 |
| `kwaf mode` / `kwaf 7` | `scripts/mode.sh` | 切换站点防护模式（支持 `kwaf mode 站点名 block`） |
| `kwaf ban` / `kwaf 8` | `scripts/ban.sh` | IP 封禁管理（支持 `kwaf ban add 1.2.3.4 3600`、`kwaf ban del 1.2.3.4`） |
| `kwaf logs` / `kwaf 9` | `scripts/logs.sh` | 彩色格式化实时攻击日志（`kwaf logs -n 100`） |
| `kwaf crs` / `kwaf 10` | `scripts/crs_update.sh` | 在线下载并更新 OWASP CRS，自动备份 + 热编译 + 失败回滚 |
| `kwaf uninstall` / `kwaf 11` | `scripts/uninstall.sh` | 终端卸载（询问是否恢复已隔离的官方 WAF，再恢复 Nginx 并清理文件） |
| `kwaf conflicts` / `kwaf 12` | `scripts/conflicts.sh` | 冲突检测与官方 WAF 隔离/恢复（`scan [--deep]` / `quarantine` / `restore` / `manual`） |

> 实现原理：`/usr/bin/kwaf` 软链接到 `/www/server/kwaf/kwaf.sh`。脚本通过本地 Unix Socket（`/run/kwaf/kwafd.sock`）调用核心接口，不需要宝塔面板登录态，离线内网环境也能用（守护进程不在时冲突维护会自动降级调用 `kwafd` 离线维护命令）。手动安装或升级 CLI 可执行 `bash /www/server/panel/plugin/kwaf/install.sh`。

## 宝塔官方 WAF（btwaf）冲突处理与实验性隔离（v0.5.0）

### 为什么宝塔里「关闭官方 WAF」后仍提示冲突？

官方 WAF 的关闭开关只把 `/www/server/btwaf/config.json` 的 `open` 改为 `false`；`/www/server/panel/vhost/nginx/btwaf.conf` 仍在 Nginx 配置里注册 `lua_shared_dict`、`init_by_lua_file`、`access_by_lua_file`、`body_filter_by_lua_file` 和 `lua_package_path`。只要这些 Nginx 钩子还在加载，两台 WAF 就同时处于请求链上。

v0.5.0 起 KWAF 按 **Nginx 活动配置图中的真实钩子** 判断冲突，不再仅凭目录存在弹红色警告：
- 仅目录残留（未挂载钩子）：普通信息提示，不影响开启 KWAF；
- 活动钩子仍挂载：红色告警并列为阻断项，KWAF 在钩子冲突时拒绝强行改写 80/443 端口；开启站点前还会做深度检测（`nginx -t`、公网/回源端口非 Nginx 进程占用、ModSecurity/NAXSI/其他 Lua WAF、`lua_package_path` 重复、`real_ip_header` 多处定义、SELinux、官方 WAF crontab/systemd 残留等）。

### 手动关闭官方 WAF 钩子（不使用自动隔离也可以）

在 SSH 终端执行（完整注释掉钩子，不删除官方 WAF 数据目录）：

```bash
# 1. 建备份目录并备份（放 /root，不放 /tmp 防重启丢失）
BK="/root/btwaf_manual_backup_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BK"
cp -a /www/server/nginx/conf/nginx.conf "$BK/nginx.conf" 2>/dev/null || true
cp -a /www/server/panel/vhost/nginx/btwaf.conf "$BK/" 2>/dev/null || true

# 2. 把官方 WAF 的 Nginx 挂载文件移出 *.conf 匹配范围
if [ -f /www/server/panel/vhost/nginx/btwaf.conf ]; then
  mv /www/server/panel/vhost/nginx/btwaf.conf "$BK/"
fi

# 3. 检查是否还有未注释的 btwaf 引用（若有输出，手动编辑注释对应行）
grep -RInE '^[^#]*btwaf' /www/server/nginx/conf/nginx.conf /www/server/panel/vhost/nginx/*.conf 2>/dev/null || true

# 4. 语法校验通过后平滑重载
/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload
```

也可在面板「全局设置 → 冲突检测 → 手动处理命令教程」或执行 `kwaf conflicts manual` 直接复制。

### 实验性自动隔离 / 恢复（必须手动确认）

入口：宝塔面板「全局设置 → 冲突检测」，或终端 `kwaf conflicts quarantine` / `kwaf conflicts restore`。

- **手动确认**：隔离必须输入 `确认隔离`，恢复必须输入 `确认恢复`；安装、启动、扫描过程绝不自动隔离任何第三方 WAF。
- **精确隔离与字节级还原**：纯 `btwaf*.conf` 钩子文件校验 SHA256 后移入 `/www/server/kwaf/backups/conflicts/<编号>/files/`；混在其他文件里的 btwaf 语句只注释对应语句并记录 base64 原文标记；若主配置显式 `include` 了钩子文件，优先注释该 `include` 行而不移动原文件。
- **不覆盖新配置与后续端口改动**：恢复按标记定位原行；若隔离后同一行的非钩子语句被改动（例如 `listen` 端口调整），保留当前非钩子语句并补回原钩子语句。若原路径出现了内容不同的新文件（例如隔离后宝塔又「修复/重装」过官方 WAF），恢复会预检拒绝并提示手动处理，不静默覆盖。支持多次追加隔离后按最后一次移动记录还原。
- **事务与失败回滚**：操作全程加进程锁与磁盘锁，先生成清单再落盘，写完后检查无残留钩子、花括号配对、`nginx -t` 与平滑 reload；任一步失败自动回滚到操作前状态。
- **边界说明**：
  - 只隔离 Nginx 配置钩子，不删除/移动 `/www/server/btwaf` 与 `/www/server/panel/plugin/btwaf`；
  - 不自动改 crontab 或禁用 systemd 单元（扫描出残留后台任务会给出 `manual_action` 参考命令）；
  - `total.conf` 属于宝塔日志统计组件，默认不处理，可在隔离时勾选/加 `--include-total` 一并处理；
  - 隔离备份放在 `/www/server/kwaf/backups/conflicts/` 下持久保存（不放在 `/tmp`）。

### 卸载 KWAF 时恢复官方 WAF（可选，默认开启）

- 面板卸载卡提供「卸载时恢复已隔离的官方 WAF 钩子」勾选框（默认勾选），CLI `kwaf uninstall` 会交互询问（`--restore-conflicts` / `--no-restore-conflicts` 可直接指定）。
- 卸载严格按顺序执行：先 `disable_all` 交还 80/443 并恢复 KWAF 接管的 Nginx 配置 → 再按勾选恢复官方 WAF 隔离钩子（守护进程不在时自动用 `kwafd --conflict-restore` 离线恢复）→ 成功后才清理服务与目录。
- **恢复失败即中止卸载**：保留 KWAF 文件与全部隔离备份，不会继续删除；可处理冲突文件后重试，或直接运行备份目录里的 `manual_restore.sh`（独立 bash+Python 脚本，不依赖 KWAF 服务或插件是否存在）。
- 若选择不恢复且存在隔离备份，卸载前会自动把备份完整复制到 `/root/kwaf_conflict_backups_<时间戳>/`（附独立恢复脚本与说明），避免 `rm -rf /www/server/kwaf` 把恢复能力一起删掉。

## 首次使用流程（用户协议与全站开启确认）

1. **用户协议确认**：插件安装（或首次升级带协议门禁版本）后，进入宝塔左侧「KWAF」会先显示《KWAF 用户协议》全屏确认页，必须勾选同意后才能进入管理界面。确认状态保存在服务器 `/www/server/kwaf/data/agreement.json`（换浏览器/电脑无需重复确认，协议版本升级时重新确认）。进入后可在「全局设置 → 大屏定位与系统维护 → 查看用户协议」随时重读。
2. **全站开启弹窗**：同意协议进入后，如仍有未接入防护的宝塔站点，会弹出「是否打开所有站点防护模式？」对话框，可选「拦截模式（推荐）」或「观察模式」。确认后由核心接口 `/api/sites/enable_all` 一次性完成批量接入、冲突阻断扫描、Nginx `listen` 端口改写与平滑 reload（单次校验生效，避免逐站 reload）；选择「暂不开启」则不再自动打扰，之后可在「站点防护」页点击「一键开启全部站点」手动触发。
3. **升级说明**：升级不会自动同意协议，也不会自动开启站点防护或隔离官方 WAF，全部由管理员在页面手动确认。

## 开源协议与第三方声明

本项目基于 **Apache License 2.0** 免费开源（详见 [LICENSE](./LICENSE)），允许个人与企业免费使用、修改和二次分发（需保留版权与许可声明）。

第三方组件与数据说明详见 [NOTICE](./NOTICE)：

- [Coraza](https://github.com/corazawaf/coraza)：Apache-2.0
- [OWASP Core Rule Set (CRS)](https://github.com/coreruleset/coreruleset)：Apache-2.0（运行时加载，不随本仓库分发规则包）
- [Three.js](https://github.com/mrdoob/three.js)：MIT
- [Natural Earth](https://www.naturalearthdata.com/)：公有领域（CC0），仅用于大屏国界/陆地轮廓
- IP 地理位置数据库使用 [DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite)（CC BY 4.0），通过 `maxminddb-golang` 读取，数据库文件由部署方单独下载、不随仓库分发。
