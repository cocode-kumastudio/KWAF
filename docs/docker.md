# KWAF Docker / Docker Compose 通用反代部署指南

适用于非宝塔环境、K8s 前置节点、已有 Nginx/Apache 或纯后端服务的 Linux 服务器。容器内 `kwafd` 以独立反向代理模式运行（`proxy_enabled=true`、`nginx_managed=false`），直接监听容器 `80/443` 并回源到 `UPSTREAM_HTTP` 指定的上游，**不修改任何外部 Nginx vhost 文件**。

## 1. 快速启动

```bash
# 在本仓库根目录执行
UPSTREAM_HTTP=http://host.docker.internal:8080 SITE_DOMAINS=example.com,www.example.com MODE=observe docker compose up -d --build

# 查看日志与初始运行状态
docker logs -f kwaf
curl -s http://127.0.0.1/api/health   # 业务入口健康由上游响应决定；核心 UDS 状态见下方管理 API
curl -s http://127.0.0.1:19443/api/health
```

初始默认 `MODE=observe`（观察模式）：请求照常转发到上游，但攻击命中只写日志，适合上线前观察 1–3 天误报。确认正常后切换拦截模式：

```bash
# 方式一：改 docker-compose.yml 的 MODE 为 block 并删除数据卷内旧 config.json 后重建（首次配置只生成一次）
# 方式二（推荐，保留所有其它配置）：通过回环管理 API 把站点模式改为 block
curl -s -X POST http://127.0.0.1:19443/api/config \
  -H 'Content-Type: application/json' \
  -d '{"sites":{"example.com":{"name":"example.com","domains":["example.com"],"mode":"block","upstream_http":"http://host.docker.internal:8080"}},"proxy_enabled":true,"nginx_managed":false}'
```

注意：`/api/config` POST 支持部分键合并，但替换 `sites` 内单个站点时请带上该站点的完整 `domains` 与 `upstream_http` 字段。

## 2. 环境变量说明

| 变量 | 默认值 | 说明 |
|---|---|---|
| `UPSTREAM_HTTP` | `http://host.docker.internal:8080` | HTTP 上游地址（须带 `http://` 或 `https://` scheme），支持域名或 compose 服务名 |
| `UPSTREAM_HTTPS` | 空 | HTTPS 回源地址（如 `https://host.docker.internal:8443`），留空时 HTTPS 优先走 `UPSTREAM_HTTP` |
| `SITE_DOMAINS` | `localhost` | 保护的域名列表，逗号分隔；支持精确域名与单层通配 `*.example.com`（RFC 6125，仅匹配一层子域） |
| `MODE` | `observe` | 首次生成配置时的站点模式：`observe` 或 `block` |
| `SSL_CERT` / `SSL_KEY` | 空 | 容器内 PEM 证书路径（建议放到 `/data/certs/` 挂载卷中）；配置后自动监听 443 |
| `TECH_STACK_PRUNE` | `false` | 首次生成配置时是否开启按站点技术栈裁剪无关语言规则 |
| `METRICS_LISTEN` | `0.0.0.0:19190` | 容器内 Prometheus 指标监听（便于同网络 Prometheus 抓取 `http://kwaf:19190/metrics`） |
| `ADMIN_TCP_ENABLE` | `1` | 是否启动容器内 `socat` 管理桥接（`19443 -> /run/kwaf/kwafd.sock`） |

数据持久化：所有可写状态（`config.json`、脱敏日志统计、封禁快照、自定义规则、备份）均位于容器 `/data` 目录，对应 `docker-compose.yml` 的 `./kwaf-data:/data`。OWASP CRS 4.18.0 基础规则只读内置在镜像 `/opt/kwaf/crs`，升级镜像即升级规则底座，且历史误报样本回归门禁自动保护升级。

## 3. 常见拓扑

### 拓扑 A：KWAF 作为公网最外层网关
域名 A 记录指向服务器公网 IP，安全组只放行 80/443，真实后端只监听宿主机回环 `127.0.0.1:8080`（或内网网卡）。若上游只监听宿主 `127.0.0.1`，在 Linux 下 compose 需把上游地址写为宿主机内网 IP 或在 compose 中设置 `network_mode: host`（`network_mode: host` 时删除 `ports` 段，管理端口需通过 `ADMIN_TCP_PORT` 且确认宿主机防火墙限制 19443 仅本机可访问）。

### 拓扑 B：前置 Nginx / 宝塔在外、KWAF 只做旁路镜像（Mirror）
若外层已有 Nginx 持有 80/443 不想换架构，可让 Nginx 用 `mirror` 把流量副本发到 KWAF 容器（容器内 `MIRROR_ENABLED=true` 且需 Nginx 与容器共享回环或使用 `network_mode: container:kwaf`），在面板 Mirror 报告卡查看预估拦截率。宝塔单机用户请优先使用宝塔插件版的一键 Mirror 卡，无需手工改容器网络。

## 4. 管理接口说明（安全边界）

容器内的 `19443` 是直通 UDS 管理套接字的 HTTP 明文接口（KWAF 原生鉴权依赖宝塔面板会话或本机回环边界），`docker-compose.yml` 默认**只映射到宿主机 `127.0.0.1:19443`**。切勿把 `19443` 映射到 `0.0.0.0` 公网地址；如需远程管理，请通过 SSH 隧道：

```bash
ssh -L 19443:127.0.0.1:19443 root@<服务器IP>
# 本地浏览器或 curl 访问 http://127.0.0.1:19443/api/...
```

## Prometheus 指标抓取

核心 `metrics_listen` 出于安全默认只监听容器内回环 `127.0.0.1:19190`。入口脚本会在容器内额外启动一个 socat 转发（容器端口 `19191` → `127.0.0.1:19190`），因此只需在 compose 取消注释：

```yaml
ports:
  - "127.0.0.1:19191:19191"
```

即可在宿主机通过 `curl http://127.0.0.1:19191/metrics` 抓取 Prometheus 指标。设 `METRICS_FORWARD_PORT=""` 可关闭该转发。
