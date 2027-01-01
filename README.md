<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="plugin/kwaf/static/brand_logo_dark.png">
    <source media="(prefers-color-scheme: light)" srcset="plugin/kwaf/static/brand_logo_light.png">
    <img alt="KWAF" src="plugin/kwaf/static/brand_logo_light.png" width="340">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/cocode-kumastudio/KWAF/blob/main/LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="https://github.com/cocode-kumastudio/KWAF/releases"><img alt="Version" src="https://img.shields.io/badge/version-27.1.1-brightgreen.svg"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-1.23-00ADD8.svg">
  <img alt="OWASP CRS" src="https://img.shields.io/badge/OWASP%20CRS-4.18.0-orange.svg">
  <a href="https://github.com/cocode-kumastudio/KWAF/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/cocode-kumastudio/KWAF/actions/workflows/ci.yml/badge.svg"></a>
</p>

**专为宝塔面板打造的免费开源 WAF（Apache-2.0）**：Go + Coraza + OWASP CRS 4.18 防护核心，原生嵌入宝塔左侧菜单，一键接入站点、随时一键退回 Nginx。除宝塔端口接管外，也支持 **Nginx Mirror 旁路试跑**（不接管端口评估拦截率）与 **Docker / Compose 独立反代**。

相比「堆规则条数」，KWAF 更专注三件生产环境最要命的事：

1. **误报可治理，上线有门禁**：攻击日志一键按「域名 / 路径 / 参数名」最小范围加白，脱敏样本自动进入回归库；改补丁、导规则包、升级 CRS 前自动回放正常流量与历史误报样本，超阈值拒绝上线。新规则可先放「影子模式」只观察不拦截。
2. **业务不断线，出事能自动退回**：5 秒外部看门狗、`kwafd` 异常自动交还 80/443 并还原 Nginx；每次热更新保留配置快照，监控到上游 5xx 或 TLS 握手失败超阈自动熔断回滚。
3. **透明可审计，不绑架用户**：默认非混淆可复现构建（两次构建字节一致断言）；规则包默认 KWPK2 纯 Ed25519 签名，不加密、不绑机、无到期；**绝不自动隔离宝塔官方 WAF 或其他第三方 WAF**。

## 目录

- [快速开始（一行安装）](#快速开始一行安装)
- [核心能力一览](#核心能力一览)
- [部署方式与接入形态](#部署方式与接入形态)
- [面板导览与终端命令](#面板导览与终端命令)
- [规则包体系与离线工具](#规则包体系与离线工具)
- [开源透明承诺：可复现构建](#开源透明承诺可复现构建)
- [默认安全防护设计](#默认安全防护设计)
- [宝塔生态冲突处理](#宝塔生态冲突处理)
- [首次使用流程](#首次使用流程)
- [目录结构与本地构建](#目录结构与本地构建)
- [开源协议与第三方声明](#开源协议与第三方声明)

完整功能明细见 [`FEATURES.md`](./FEATURES.md)，各版本变更记录见 [`CHANGELOG.md`](./CHANGELOG.md)。

## 快速开始（一行安装）

在服务器 SSH 终端（root）执行：

```bash
curl -sSO https://raw.githubusercontent.com/cocode-kumastudio/KWAF/main/install.sh && bash install.sh
```

国内服务器访问 GitHub 较慢时，可加加速前缀：

```bash
curl -sSO https://raw.githubusercontent.com/cocode-kumastudio/KWAF/main/install.sh && GH_PROXY=https://ghfast.top bash install.sh
```

**安装脚本会自动完成：**
1. 下载官方 GitHub Release 预编译静态二进制（无需服务器安装 Go；下载失败自动回退临时工具链源码编译）；
2. 安装 OWASP CRS 4.18.0（已存在则保留自定义配置）与 DB-IP GeoIP 数据库；
3. 注册 `kwafd.service` 与外部看门狗，安装宝塔左侧「KWAF」菜单插件和终端命令 `kwaf`；
4. 自动执行面板加载优化（内容哈希缓存键、首屏 ES Module `modulepreload`、开启并持久化 TCP BBR + fq），缓解宝塔面板升级后白屏与跨网加载慢。

**安装后的安全边界：**
- **默认不接管 80/443 端口**，现有网站照常运行；需要你进入「站点与规则 → 站点防护」点击开启（或首次进入时确认全站开启弹窗）才会接入，开启后默认 `block` 拦截模式，怕误伤可选观察模式或先挂 Mirror 旁路。
- **再次执行同一行命令即安全升级**：自动备份旧二进制与插件目录，保留 `config.json` 与业务数据，不会自动同意协议、自动开启防护或隔离其他 WAF。

常用参数：

```bash
bash install.sh --version v27.1.1        # 指定安装某个版本
bash install.sh --build                  # 强制从源码编译
bash install.sh --takeover example.com   # 安装后直接接管指定站点（可多次指定）
```

## 核心能力一览

| 能力域 | 包含功能 |
| --- | --- |
| **Web 防护与规则** | Coraza + OWASP CRS 4.18、10 条国内 CMS 明文专杀规则、SecLang 虚拟补丁热编译（带安全守卫）、上传图片马/ZIP 炸弹检测、响应身份证/手机号脱敏、按站点技术栈裁剪规则 |
| **CC、反爬与主动防护** | IP+域名/IP+URI 令牌桶 CC 限速、登录爆破双判定、阈值自动封禁、自研无损 TLS ClientHello 解析 JA3/JA4、SHA-256 PoW + HMAC Cookie 无感挑战、API 参数画像自学习、HMAC 蜜饵链接与蜜饵账号、蜘蛛双向 DNS 白名单 |
| **误报治理闭环** | 日志一键最小作用域加白（域名/路径前缀/参数名）、脱敏误报样本回归门禁（最多 800 条）、正常流量回放预检（默认误报阈值 2%）、独立影子规则盒观察与自动转正、沙盒攻击演练、虚拟补丁工厂（ReDoS 压测 + 泛化自检） |
| **业务连续性** | 5s 外部看门狗自动交还 80/443、每次热更新快照与 5xx/TLS 失败熔断回滚、按 IP 哈希百分比灰度、一键临时直通 Nginx、Nginx 配置自动备份回滚、安全卸载口令确认 |
| **接入与生态兼容** | 80/443 接管 / Nginx Mirror 旁路 / Docker 反代三种形态；SNI 证书精确匹配与 60s 自动感知续签；强制 HTTPS 防 301 死循环改写；Cloudflare 官方网段防漏与 SSL 预检；SSE 流式与 WebSocket 透传；大 Body 三策略与单一流缓存；单站回源超时 |
| **多机与可视化运维** | HMAC-SHA256 无中心封禁联防与主控聚合下发、Prometheus `/metrics` 与 24h P95/P99 曲线、Three.js 3D 地球大屏与地域一键封禁、CSV/TXT/HTML 报表导出、终端 `kwaf` 命令行、宝塔菜单自愈与面板防白屏提速 |

## 部署方式与接入形态

### 工作原理

`kwafd` 作为反向代理核心按域名把正常流量转发给本机 Nginx（回环内部端口 18080 / 18443），规则与策略热加载，无需为每个站点手写 Nginx 检测规则。管理面只监听本机 Unix Socket，公网无法直连。

```mermaid
flowchart LR
    C[访客 / CDN] -->|80 / 443 或 CDN 回源| K[kwafd 防护核心<br/>Coraza + CRS 4.18<br/>CC / ACL / TLS指纹 / 蜜饵 / 参数画像]
    K -->|拦截| B[403 / 429 / 封禁<br/>记录攻击日志与归因]
    K -->|放行·回源带原始 SNI| N[本机 Nginx<br/>内部端口 18080 / 18443]
    N --> W[PHP / Java / 静态站点]
    P[宝塔面板 KWAF 插件] <-->|Unix Socket<br/>SO_PEERCRED + CSRF| K
    P -->|备份 / 改写 / nginx -t / reload| N
    WD[外部看门狗 5s 巡检] -.异常自动交还 80/443.-> N
```

三种流量接入形态可按站点选择，互不冲突：

| 接入形态 | 是否接管 80/443 | 适用场景 |
| --- | --- | --- |
| **端口接管（拦截 / 观察模式）** | 是（你在面板点开启后） | 正式防护生产站点，享受完整拦截、CC、PoW 与蜜饵能力 |
| **Nginx Mirror 旁路** | 否 | 零风险试跑评估拦截率与误报；镜像子请求仅回环可达、立即回 204，不影响主请求 |
| **Docker / Compose 反代** | 由容器映射决定 | 非宝塔环境、容器化网关或独立上游反代 |

### 方式一：一行脚本在线安装（宝塔推荐）

见上文[快速开始](#快速开始一行安装)。支持 `--version`、`--build`、`--takeover` 参数；升级重复执行同一命令即可。

### 方式二：宝塔「导入插件」zip 包安装（离线/内网友好）

Release 页面提供内置对应架构 `kwafd` 的 `kwaf-bt-plugin-amd64.zip` 与 `kwaf-bt-plugin-arm64.zip`（内部顶层目录 `kwaf/`）：

1. 按服务器 CPU 架构下载 zip 与 `.sha256`，执行 `sha256sum -c` 核对。
2. 在宝塔面板「软件商店 → 第三方应用/导入插件」上传 zip。
3. 安装时自动把包内 `kwafd` 原子安装到 `/www/server/kwaf/kwafd`、拉取 OWASP CRS 4.18.0、注册并启动 `kwafd.service`、安装外部看门狗、注入左侧菜单并执行面板加载优化。
4. 导入后默认不接管端口；可先在「误报与日志 → Mirror 旁路观察」挂旁路试跑，确认拦截率后再到「站点与规则 → 站点防护」正式开启。

### 方式三：Docker / Docker Compose 独立反代（不限宝塔）

仓库根目录内置多阶段 `Dockerfile`、`docker-compose.yml` 与 `docker/entrypoint.py`。容器内 `kwafd` 直接监听 80/443 做独立反代（不改写外部 Nginx），默认以 `observe` 观察模式保护 `UPSTREAM_HTTP`：

```bash
UPSTREAM_HTTP=http://host.docker.internal:8080 SITE_DOMAINS=example.com MODE=observe docker compose up -d --build
```

环境变量、HTTPS 证书挂载与 SSH 隧道管理详见 [`docs/docker.md`](./docs/docker.md)。

### 方式四：手动从源码部署

源码仓库不包含编译后的二进制、OWASP CRS 规则包与 GeoIP 数据库（可直接用 Release 预编译静态二进制替代第 1 步）：

```bash
# 1. 编译 Linux amd64 静态二进制
cd kwafd
go build -o kwafd .
cd ..
mkdir -p /www/server/kwaf
install -m 755 kwafd/kwafd /www/server/kwaf/kwafd

# 2. 安装 OWASP CRS 4.18.0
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

部署完成后，登录宝塔面板左侧点击 **KWAF**，在「站点与规则 → 站点防护」开启需要防护的网站即可（默认 `block` 拦截模式，也可选 `observe` 先观察误报）。

> 使用 Cloudflare 等 CDN 时，请在开启防护前把 CDN 回源网段加入 `config.json` 的 `trusted_proxies`（或在「设置与运维 → 可信代理与回源 TLS」配置），否则 KWAF 看到的来源 IP 全是 CDN 节点。

### HTTPS 证书与 Cloudflare 兼容要点

- **公网 443 证书选择**：SNI 精确匹配 → `server_name` 通配符与证书 SAN 通配符（仅单层子域）→ 确定性选择未过期证书。共享同一证书文件的多个站点都会正确注册各自域名。
- **自动感知证书变更**：每 60 秒巡检 vhost `ssl_certificate` 路径与文件变化，宝塔补配或续签后无需重启；HTTP-only 站点收到 HTTPS 请求自动回源到其 HTTP 内部端口（18080），不会串到默认 SSL 站点。
- **回源 SNI 与强制 HTTPS**：回源 18443 始终携带原始访问域名 SNI；端口接管自动把宝塔「强制 HTTPS」的 `if ($server_port != 443)` 改写为 `$scheme != https`，避免 HTTPS 被 301 自跳转死循环（关闭/卸载恢复原配置时同步还原）。
- **Cloudflare SSL 模式**：建议 **Full (Strict)**，确保源站证书未过期且域名在 SAN 范围内（多级子域如 `a.b.example.com` 需单独签发证书）。「高级防护」子页提供源站 IP 防漏与证书配对/有效期/SAN 预检。

## 面板导览与终端命令

顶部导航采用 7 个分组下拉（主按钮直达主页面，下拉直达高频弹窗与二级页签）：

- **概览**：安全态势概览、3D 防护大屏、安全运营报告摘要与 HTML 报告下载。
- **站点与规则**：站点防护、一键开启全部站点、规则与补丁、新增虚拟补丁、CRS 更新与预检、开源规则包中心。
- **拦截与访问**：封禁与白名单、IP/CIDR 加白拉黑、国家/地区拦截、URL 黑白名单、UA 拦截、HTTP 方法管控。
- **误报与日志**：误报总览、精准加白列表、手动精准加白、影子模式、Mirror 旁路、攻击日志与 CSV/TXT 导出。
- **高级防护**：灰度熔断回滚、运行保障与回放预检、主动防护矩阵（TLS 指纹/PoW/参数画像/蜜饵）、补丁工厂、源站防漏、多机联防、规则包中心。
- **安全工具箱**：沙盒演练、SQLi/XSS/RCE 快捷样本测试、报告摘要与一键复制。
- **设置与运维**：CC 频率限制、智能自动封禁、登录爆破、Web 与请求体策略、CRS 严格度与误报规则、可信代理与回源 TLS、冲突检测、守护进程与应急恢复、大屏定位与菜单自愈。

### 终端命令行（`kwaf`）

与宝塔 `bt` 一致：SSH 输入 `kwaf` 弹出交互编号菜单，或直接 `kwaf <子命令>` 一步执行：

```bash
kwaf                 # 打开编号菜单（q 退出）
kwaf help            # 查看命令帮助
```

| 快捷命令（或编号） | 脚本 | 功能 |
| --- | --- | --- |
| `kwaf status` / `kwaf 1` | `scripts/status.sh` | 服务状态、引擎健康、CRS 版本、站点模式与封禁数 |
| `kwaf restart` / `kwaf 2` | `scripts/restart.sh` | 重启核心服务并做健康检查 |
| `kwaf start` / `kwaf 3` | `scripts/start.sh` | 启动核心服务 |
| `kwaf stop` / `kwaf 4` | `scripts/stop.sh` | 安全停止（先交还 80/443 再停服务） |
| `kwaf emergency` / `kwaf 5` | `scripts/emergency.sh` | 一键应急关闭防护并恢复 Nginx 原配置直连 |
| `kwaf reconcile` / `kwaf 6` | `scripts/reconcile.sh` | 同步新站点端口 / 恢复 80、443 接管 |
| `kwaf mode` / `kwaf 7` | `scripts/mode.sh` | 切换站点防护模式（`kwaf mode 站点名 block`） |
| `kwaf ban` / `kwaf 8` | `scripts/ban.sh` | IP 封禁管理（`kwaf ban add 1.2.3.4 3600` / `kwaf ban del 1.2.3.4`） |
| `kwaf logs` / `kwaf 9` | `scripts/logs.sh` | 彩色实时攻击日志（`kwaf logs -n 100`） |
| `kwaf crs` / `kwaf 10` | `scripts/crs_update.sh` | 在线更新 OWASP CRS（自动备份 + 预检 + 失败回滚） |
| `kwaf uninstall` / `kwaf 11` | `scripts/uninstall.sh` | 终端卸载（询问是否恢复已隔离的官方 WAF 钩子） |
| `kwaf conflicts` / `kwaf 12` | `scripts/conflicts.sh` | 冲突检测与官方 WAF 钩子手动隔离/恢复（`scan` / `quarantine` / `restore` / `manual`） |

CLI 通过本地 Unix Socket（`/run/kwaf/kwafd.sock`）调用核心接口，不依赖宝塔登录态，离线内网可用；守护进程不在时冲突维护自动降级调用 `kwafd` 离线维护命令。

## 规则包体系与离线工具

### KWPK2 纯签名包与明文 JSON

`.kwafpack` 默认采用 **KWPK2** 格式：`KWPK2`（5 字节魔数）+ 4 字节大端头长度 + JSON 头（`version=2`、`pack_id`、`name`、`issued_at`、`encoding`(`plain`/`gzip`)、`sig`）+ 正文（明文 JSON 或确定性 gzip）。

- **只做 Ed25519 数字签名防供应链篡改**（摘要 `SHA256(canonicalHeader(sig="") || bodyBlob)`，使用面板配置的 `pack_vendor_pubkey` 验签）：**不加密、不绑定机器码、不设到期时间**。
- **100% 可审计**：导入后可在「站点与规则 → 开源规则包中心」（或「高级防护」下「规则包中心」子页）点击「查看明文」；也可直接导入 `.json` 明文规则写入「虚拟补丁」列表逐条启停编辑。
- 所有规则包与 JSON 导入在生效前均自动执行规则编译校验与正常流量回放预检 + 历史误报样本门禁。

离线签发与查看命令：

```bash
# 1. 生成规则签名 Ed25519 密钥对（vendor_public.key 填面板，私钥离线保管）
./kwafd pack-keygen --dir ./keys

# 2. 签发规则包（rules.json 为 VirtualPatch 数组或 {"name":"...","patches":[...]}；--gzip 1 可选压缩）
./kwafd pack-rules --in rules.json --out pack.kwafpack \
  --priv ./keys/vendor_private.key --name "社区公开规则包" --gzip 1

# 3. 强制验签并查看包内全部明文规则
./kwafd unpack-rules --in pack.kwafpack --pub ./keys/vendor_public.key

# 4. 不提供公钥也可直接读取明文（stderr 明确提示「未验签」）
./kwafd unpack-rules --in pack.kwafpack
```

### 社区签名规则包自动流水线

社区规则包放在 `community-rulepacks/<slug>/`（`pack.json` + `samples.json` 正/反样本，规则 ID 使用社区保留段 `[1000000, 2000000)`）。PR 自动在 Coraza 引擎验证正样本全命中、反样本零误报并演练签名；合入 `main` 后使用维护者密钥 Ed25519 签名并发布到滚动 Release `community-packs-latest`。规范详见 [`community-rulepacks/README.md`](./community-rulepacks/README.md)。

### 历史 KWPK1 加密包恢复

仅用于兼容 v0.6.0 时期生成的旧加密包（Ed25519 验签 + HKDF-SHA256 + AES-256-GCM + LicenseKey）。**新建包不会再用这种格式**：

- **面板恢复**：在规则包中心填写历史 `LicenseKey`（配置了 `pack_vendor_pubkey` 则强制验签），可直接导入激活（磁盘密文、内存解密、重启自动加载），或点「恢复为明文补丁」写入明文虚拟补丁列表并生成 `*.decrypted.json` 备份；也支持本地 `.kwafpack`「解密恢复为明文 JSON（仅下载不入库）」。
- **过期/换机可恢复**：原包已过期或机器码不一致时，只要 `LicenseKey` 正确仍可解开恢复（界面明确标注状态，不永久锁死）。
- **命令行离线恢复**：

```bash
# 解密 KWPK1 为明文 JSON（--pub 可选：提供则强制验签，未提供输出 verified=false）
kwafd decrypt-pack --in old.kwafpack --key "<LicenseKey>" --pub vendor_public.key --out plain.json

# 同效兼容命令
kwafd unpack-rules --in old.kwafpack --key keys/license.key --pub keys/vendor_public.key --out plain.json
```

## 开源透明承诺：可复现构建

KWAF 永久免费开源（Apache-2.0），自 v0.6.1 起不再采用二进制默认混淆、规则默认加密、机器码绑定或许可证有效期限制。

`build/build_secure.sh` 与官方 Release 统一使用标准 Go 工具链非混淆构建：

```bash
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid="
```

官方 Release 工作流会对同一源码连续构建两次并执行 `cmp -s` 字节一致性断言，同时发布 `BUILD_INFO.txt`（记录 Go 版本、参数与 SHA-256）和 `.sha256` 校验文件。

你可以自行验证官方二进制与源码完全一致（Linux，Go 版本以目标 Release 的 `BUILD_INFO.txt` 为准；下面以 `v27.1.1` 为例，验证其他版本时替换标签即可）：

```bash
go version  # 确认与 BUILD_INFO.txt 中的 Go 工具链版本完全一致
git clone https://github.com/cocode-kumastudio/KWAF.git && cd KWAF
git checkout v27.1.1
(cd kwafd && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o ../kwafd-self .)
sha256sum kwafd-self
curl -sSLO https://github.com/cocode-kumastudio/KWAF/releases/download/v27.1.1/kwafd-linux-amd64.sha256
cat kwafd-linux-amd64.sha256   # 与上面自行编译得到的 SHA-256 完全一致
```

> 特殊闭源二次分发仍可显式运行 `GARBLE=1 INSTALL_GARBLE=1 bash build/build_secure.sh` 启用 garble 混淆，但不属于官方默认构建方式。

## 默认安全防护设计

- **两种站点模式**：`block`（拦截模式，新接入站点默认）与 `observe`（观察模式，只记录不拦截），另有 `off`（关闭该站防护）。
- **管理面隔离**：核心守护进程仅监听 Unix Socket（`/run/kwaf/kwafd.sock`），校验对端进程 UID（`SO_PEERCRED`）并做文件权限隔离；插件侧接口带 CSRF Token 校验。
- **真实来源 IP**：基于 `trusted_proxies`（默认 `127.0.0.0/8`、`::1/128`）从右向左解析 `X-Forwarded-For`，不可信来源伪造 XFF 会被忽略。
- **配置自动备份回滚**：开启防护前自动备份站点原配置，任何 `nginx -t` 失败自动还原。
- **应急直通与看门狗兜底**：顶部横幅与「设置与运维 → 守护进程与应急恢复」均可一键临时直通 Nginx / 恢复防护，面板不会被后台同步逻辑抢回端口；`kwafd` 异常退出且非手动直通时看门狗自动还原端口。
- **安全卸载**：「卸载 KWAF」需手动输入 `确认卸载`；先恢复 Nginx 原配置并确认成功后再清理服务与文件，不影响宝塔面板、网站文件与数据库。

## 宝塔生态冲突处理

### 为什么宝塔里「关闭官方 WAF」后仍提示冲突？

宝塔官方 WAF 的关闭开关只把 `/www/server/btwaf/config.json` 的 `open` 改为 `false`；`/www/server/panel/vhost/nginx/btwaf.conf` 仍在 Nginx 里注册 `lua_shared_dict`、`access_by_lua_file`、`body_filter_by_lua_file` 等钩子。只要钩子还在加载，两套 WAF 就同时在请求链上。

KWAF 按 **Nginx 活动配置图中的真实钩子** 判断冲突：
- 仅目录残留（未挂载钩子）：普通信息提示，不影响开启 KWAF；
- 活动钩子仍挂载：红色告警并列为阻断项，KWAF 在钩子冲突时拒绝强行改写 80/443；开启站点前还会深度检测（`nginx -t`、端口占用、ModSecurity/NAXSI/其他 Lua WAF、`lua_package_path` 重复、`real_ip_header` 多处定义、SELinux、crontab/systemd 残留等）。

### 手动关闭官方 WAF 钩子（推荐先手动确认）

在 SSH 终端执行（完整移出钩子文件，不删除官方 WAF 数据目录）：

```bash
BK="/root/btwaf_manual_backup_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BK"
cp -a /www/server/nginx/conf/nginx.conf "$BK/nginx.conf" 2>/dev/null || true
cp -a /www/server/panel/vhost/nginx/btwaf.conf "$BK/" 2>/dev/null || true

if [ -f /www/server/panel/vhost/nginx/btwaf.conf ]; then
  mv /www/server/panel/vhost/nginx/btwaf.conf "$BK/"
fi

grep -RInE '^[^#]*btwaf' /www/server/nginx/conf/nginx.conf /www/server/panel/vhost/nginx/*.conf 2>/dev/null || true
/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload
```

也可在「设置与运维 → 运行环境冲突检测 → 手动处理命令教程」或执行 `kwaf conflicts manual` 复制。

### 可回滚的手动隔离 / 恢复（必须手动输入口令）

入口：「设置与运维 → 运行环境冲突检测」或终端 `kwaf conflicts quarantine` / `kwaf conflicts restore`。

- **绝不自动隔离**：安装、启动、扫描、升级过程绝不自动隔离任何第三方 WAF；隔离必须输入 `确认隔离`，恢复必须输入 `确认恢复`。
- **精确移动与还原**：纯 `btwaf*.conf` 钩子文件校验 SHA256 后移入 `/www/server/kwaf/backups/conflicts/<编号>/files/`；混在其他文件里的语句只注释对应行并记录 base64 原文标记；显式 `include` 优先注释 `include` 行而不移动原文件。
- **不覆盖后续改动**：恢复按标记定位原行，若同行非钩子语句（如 `listen` 端口）已变化，保留新语句补回原钩子；若原路径出现内容不同的新文件，恢复预检拒绝并提示手动处理。支持多次追加隔离后按最后记录还原。
- **事务与失败回滚**：全程进程锁 + 磁盘锁，操作前生成清单，写完后检查钩子残留、花括号配对、`nginx -t` 与平滑 reload，任一步失败自动回滚。
- **边界**：只处理 Nginx 配置钩子，不删除/移动 `/www/server/btwaf` 与插件目录，不自动改 crontab 或禁用 systemd（扫描到残留后台任务只给出 `manual_action` 参考命令）；`total.conf`（日志统计组件）默认不处理，可加 `--include-total` 处理。隔离备份持久保存在 `backups/conflicts/`（不放 `/tmp`）。

### 卸载 KWAF 时恢复已隔离的官方 WAF（可选，默认开启）

- 卸载卡默认勾选「卸载时恢复已隔离的官方 WAF 钩子」，CLI `kwaf uninstall` 交互询问（`--restore-conflicts` / `--no-restore-conflicts` 可直指定）。
- 严格顺序：先 `disable_all` 交还 80/443 并还原 KWAF 接管的 Nginx 配置 → 再恢复官方 WAF 隔离钩子（守护进程不在时用 `kwafd --conflict-restore` 离线恢复）→ 成功后才清理服务与目录。
- **恢复失败即中止卸载**，保留文件与备份；不恢复且存在隔离备份时，会自动把备份完整复制到 `/root/kwaf_conflict_backups_<时间戳>/`（附独立恢复脚本）后再清理。

## 首次使用流程

1. **用户协议确认**：首次进入宝塔左侧「KWAF」显示《KWAF 用户协议》确认页，勾选同意后进入（状态保存在 `/www/server/kwaf/data/agreement.json`，协议版本升级时重新确认）。可随时在「设置与运维 → 大屏定位与菜单集成 → 查看用户协议」重读。
2. **全站开启弹窗**：若仍有未接入站点，弹出「是否打开所有站点防护模式？」对话框，可选「拦截模式（推荐）」或「观察模式」，由 `/api/sites/enable_all` 一次性批量接入、冲突阻断扫描、`nginx -t` 校验后单次平滑 reload；选「暂不开启」不再自动打扰，之后可在「站点与规则 → 一键开启全部站点」手动触发。
3. **升级不代做决策**：升级不会自动同意协议、自动开启站点防护或隔离其他 WAF。

## 目录结构与本地构建

```text
kwafd/                 # Go 核心守护进程（反代、Coraza 引擎、ACL、CC/爆破、GeoIP、主动防护、灰度、管理 API）
plugin/kwaf/           # 宝塔面板原生插件
  ├── kwaf_main.py     # 后端 Flask 接口（封装 Unix Socket API、站点开关、导出与卸载）
  ├── kwaf_menu.py     # 菜单/路由注入、modulepreload/BBR 优化、升级自愈与还原
  ├── kwaf_ui.html     # 管理后台单页界面（7 分组导航 + 弹窗设置）
  ├── static/          # 大屏静态资源与品牌 Logo（Three.js、地球数据、asset_loader）
  ├── kwaf.sh          # 终端管理入口（/usr/bin/kwaf）
  ├── rules/community/ # 国内 CMS 开源专杀 SecLang 规则
  └── scripts/         # kwaf 子命令脚本与外部看门狗（watchdog.sh 等）
community-rulepacks/   # 社区规则包目录与正反样本门禁规范
docs/                  # 部署补充文档（Docker 等）
assets_build/          # 3D 地球地图数据与生成脚本（Natural Earth，CC0）
build/                 # 版本一致性校验、插件单测与可复现构建/打包脚本
.github/workflows/     # CI（版本/资源校验、go vet、go test -race、JS/Shell 检查、规则包门禁与签名发布）
```

环境要求：Go `1.23.10+`、Python `3.10+`（可选 Node.js 做 JS 语法检查）。

```bash
make verify          # 版本/前端一致性校验、插件单测、Python/Shell/JS 语法检查
make build           # 编译 kwafd 到 build/kwafd
make test            # go test -race ./...
make secure-build    # 默认非混淆可复现构建（输出 build/dist/；GARBLE=1 才混淆）
make package         # 打包双架构宝塔导入 zip 与源码插件包
```

## 开源协议与第三方声明

本项目基于 **Apache License 2.0** 免费开源（详见 [LICENSE](./LICENSE)），允许个人与企业免费使用、修改和二次分发（需保留版权与许可声明）。

第三方组件与数据说明详见 [NOTICE](./NOTICE)：

- [Coraza](https://github.com/corazawaf/coraza)：Apache-2.0
- [OWASP Core Rule Set (CRS)](https://github.com/coreruleset/coreruleset)：Apache-2.0（运行时下载加载，不随仓库分发）
- [Three.js](https://github.com/mrdoob/three.js)：MIT
- [Natural Earth](https://www.naturalearthdata.com/)：公有领域（CC0），用于大屏国界/陆地轮廓
- [DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite)：CC BY 4.0，由部署方单独下载、不随仓库分发
