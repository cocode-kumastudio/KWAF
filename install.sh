#!/bin/bash
# KWAF 一键安装 / 升级脚本（宝塔用户专用，免费开源 Apache-2.0）
#
# 在线安装（宝塔风格）：
#   curl -sSO https://raw.githubusercontent.com/cocode-kumastudio/KWAF/main/install.sh && bash install.sh
# 或免落盘执行：
#   curl -fsSL https://raw.githubusercontent.com/cocode-kumastudio/KWAF/main/install.sh | bash
#
# 国内服务器加速 GitHub 下载（可选）：
#   GH_PROXY=https://ghfast.top bash install.sh
#
# 可选参数：
#   --version <tag>     指定版本标签（如 v26.0.0；默认自动读取最新 GitHub Release，无 Release 则用 main 分支源码）
#   --build             强制从源码编译（默认优先下载官方预编译静态二进制，下不到自动回退源码编译）
#   --no-panel          只安装核心服务与 kwaf 终端命令，不安装宝塔插件/左侧菜单
#   --update-crs        升级安装时同时重新下载覆盖 CRS 规则库（默认保留已有规则与自定义配置）
#   --takeover <站点名> 安装完成后立即接管指定宝塔站点（可多次指定；不传则默认不接管任何网站，完全不影响现有业务）
#   --prefix <目录>     沙箱测试前缀（所有文件安装到 <目录> 下，不操作系统服务与宝塔面板，仅供测试）
set -e

REPO="${KWAF_REPO:-cocode-kumastudio/KWAF}"
GH_PROXY="${GH_PROXY:-}"
GH_PROXY="${GH_PROXY%/}"
VER="${KWAF_VERSION:-}"
BUILD_FROM_SRC=0
NO_PANEL=0
UPDATE_CRS=0
PREFIX=""
TAKEOVER_SITES=""

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VER="$2"; shift 2 ;;
        --build) BUILD_FROM_SRC=1; shift ;;
        --no-panel) NO_PANEL=1; shift ;;
        --update-crs) UPDATE_CRS=1; shift ;;
        --takeover) TAKEOVER_SITES="$TAKEOVER_SITES $2"; shift 2 ;;
        --prefix) PREFIX="${2%/}"; shift 2 ;;
        -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "未知参数: $1（使用 --help 查看帮助）" >&2; exit 1 ;;
    esac
done

KWAF_HOME="${PREFIX}/www/server/kwaf"
PLUGIN_HOME="${PREFIX}/www/server/panel/plugin/kwaf"
BIN_PATH="$KWAF_HOME/kwafd"
CRS_DIR="$KWAF_HOME/crs"
GEOIP_DIR="$KWAF_HOME/geoip"
GEOIP_MMD="$GEOIP_DIR/dbip-city-lite.mmdb"

C_G='\033[32m'; C_Y='\033[33m'; C_C='\033[36m'; C_R='\033[31m'; C_B='\033[1m'; C_N='\033[0m'
[ -t 1 ] || { C_G=''; C_Y=''; C_C=''; C_R=''; C_B=''; C_N=''; }

say()  { echo -e "${C_C}[KWAF]${C_N} $*"; }
ok()   { echo -e "${C_G}[ OK ]${C_N} $*"; }
warn() { echo -e "${C_Y}[WARN]${C_N} $*"; }
die()  { echo -e "${C_R}[FAIL]${C_N} $*" >&2; exit 1; }

TMP_DIR="$(mktemp -d /tmp/kwaf_install.XXXXXX)"
trap 'rm -rf "$TMP_DIR"; if [ -z "${PREFIX:-}" ]; then rm -f /run/kwaf_manual_restart 2>/dev/null || true; fi' EXIT

# download_url <URL> <输出路径>：自动尝试 GH_PROXY 前缀（若设置），并支持 curl / wget / python3
# 后台下载 + 每 5 秒输出一次已下载大小（防止大文件下载时 SSH 会话空闲断开，也让用户看到进度）
run_with_progress() {
    local url="$1" dst="$2" pid n=0 sz
    rm -f "$dst"
    (download_raw "$url" "$dst") >/dev/null 2>&1 &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        n=$((n + 1))
        if [ "$n" -gt 120 ]; then
            kill "$pid" 2>/dev/null || true
            return 1
        fi
        sleep 5
        if [ -f "$dst" ]; then
            sz=$(wc -c < "$dst" 2>/dev/null || echo 0)
            echo "      下载中... $((sz / 1024 / 1024)) MB"
        fi
    done
    wait "$pid"
}

download_url() {
    local url="$1" dst="$2" u short
    short="$(basename "$url" 2>/dev/null || echo "$url")"
    [ "$short" = "$url" ] && short="$(echo "$url" | tail -c 70)"
    echo "  -> 下载: $short"
    if [ -n "$GH_PROXY" ]; then
        for u in "${GH_PROXY}/${url}" "${GH_PROXY}/${url#https://}"; do
            if run_with_progress "$u" "$dst"; then return 0; fi
            warn "加速通道失败，尝试直连..."
        done
    fi
    run_with_progress "$url" "$dst"
}

download_raw() {
    local url="$1" dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 580 --retry 1 -sS -o "$dst" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -t 2 -O "$dst" "$url" 2>/dev/null
    else
        python3 - "$url" "$dst" <<'PY'
import sys, urllib.request
try:
    req = urllib.request.Request(sys.argv[1], headers={"User-Agent": "kwaf-installer"})
    with urllib.request.urlopen(req, timeout=60) as r, open(sys.argv[2], "wb") as f:
        while True:
            chunk = r.read(1024 * 256)
            if not chunk: break
            f.write(chunk)
except Exception:
    sys.exit(1)
PY
    fi
}

[ -z "$PREFIX" ] && [ "$(id -u)" -ne 0 ] && die "请使用 root 权限运行（例如 sudo bash install.sh）"
[ -z "$PREFIX" ] && [ "$(uname -s)" != "Linux" ] && die "仅支持 Linux 系统"

echo -e "${C_B}============================================================${C_N}"
echo -e "${C_B}   KWAF 一键安装程序 · 专为宝塔面板打造的免费开源 WAF${C_N}"
echo -e "   仓库: https://github.com/${REPO}"
echo -e "${C_B}============================================================${C_N}"

# [1/7] 环境检测
say "[1/7] 检查运行环境与基础工具..."
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "暂不支持的 CPU 架构：$ARCH（支持 amd64 / arm64）" ;;
esac

missing=()
command -v python3 >/dev/null 2>&1 || missing+=(python3)
command -v tar >/dev/null 2>&1 || missing+=(tar)
command -v gzip >/dev/null 2>&1 || missing+=(gzip)
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    missing+=(curl)
fi
if [ ${#missing[@]} -gt 0 ] && [ -z "$PREFIX" ]; then
    say "安装缺失的基础工具: ${missing[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y >/dev/null 2>&1 || true
        apt-get install -y "${missing[@]}" >/dev/null || true
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "${missing[@]}" >/dev/null || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "${missing[@]}" >/dev/null || true
    fi
fi
command -v python3 >/dev/null 2>&1 || die "缺少 python3"
command -v tar >/dev/null 2>&1 || die "缺少 tar"
say "系统架构: Linux ${ARCH}"

# 解析版本
VER_TAG="$VER"
if [ -z "$VER_TAG" ]; then
    say "查询最新发布版本..."
    if download_url "https://api.github.com/repos/${REPO}/releases/latest" "$TMP_DIR/latest.json"; then
        VER_TAG="$(python3 -c 'import json; print(json.load(open("'"$TMP_DIR/latest.json"'")).get("tag_name",""))' 2>/dev/null || true)"
    fi
fi
if [ -n "$VER_TAG" ]; then
    SRC_URL="https://github.com/${REPO}/archive/refs/tags/${VER_TAG}.tar.gz"
    say "目标版本: $VER_TAG"
else
    SRC_URL="https://github.com/${REPO}/archive/refs/heads/main.tar.gz"
    say "目标版本: main 最新分支"
fi

# [2/7] 准备核心二进制
say "[2/7] 准备 kwafd 核心二进制..."
mkdir -p "$KWAF_HOME/data" "$KWAF_HOME/logs" "$KWAF_HOME/backups" "$KWAF_HOME/rules/custom"
chmod 700 "$KWAF_HOME"

BIN_TMP="$TMP_DIR/kwafd-linux-${ARCH}"
GOT_BIN=0
if [ "$BUILD_FROM_SRC" -eq 0 ] && [ -n "$VER_TAG" ]; then
    REL_BIN_URL="https://github.com/${REPO}/releases/download/${VER_TAG}/kwafd-linux-${ARCH}"
    if download_url "$REL_BIN_URL" "$BIN_TMP"; then
        download_url "${REL_BIN_URL}.sha256" "$BIN_TMP.sha256" || true
        HASH_OK=1
        if [ -s "$BIN_TMP.sha256" ] && command -v sha256sum >/dev/null 2>&1; then
            EXPECT="$(awk '{print $1}' "$BIN_TMP.sha256")"
            ACTUAL="$(sha256sum "$BIN_TMP" | awk '{print $1}')"
            [ "$EXPECT" != "$ACTUAL" ] && HASH_OK=0
        fi
        if [ "$HASH_OK" -eq 1 ] && head -c 4 "$BIN_TMP" | grep -q "ELF"; then
            chmod 755 "$BIN_TMP"
            if "$BIN_TMP" --version >/dev/null 2>&1; then
                ok "使用官方预编译静态二进制（$("$BIN_TMP" --version)）"
                GOT_BIN=1
            fi
        fi
        [ "$GOT_BIN" -eq 0 ] && warn "预编译二进制校验未通过，自动改用源码编译"
    else
        warn "未下载到预编译二进制，自动回退到源码编译（无需提前装 Go）"
    fi
fi

SRC_EXTRACTED="$TMP_DIR/src"
NEED_SRC=0
[ "$GOT_BIN" -eq 0 ] && NEED_SRC=1
[ "$NO_PANEL" -eq 0 ] && NEED_SRC=1
[ "$UPDATE_CRS" -eq 1 ] || [ ! -f "$CRS_DIR/rules/REQUEST-901-INITIALIZATION.conf" ] && NEED_SRC=1

if [ "$NEED_SRC" -eq 1 ]; then
    mkdir -p "$SRC_EXTRACTED"
    if [ ! -f "$TMP_DIR/src.tar.gz" ]; then
        download_url "$SRC_URL" "$TMP_DIR/src.tar.gz" || die "源码包下载失败：$SRC_URL（可尝试设置 GH_PROXY 加速，例如 GH_PROXY=https://ghfast.top bash install.sh）"
    fi
    tar -xzf "$TMP_DIR/src.tar.gz" -C "$SRC_EXTRACTED" --strip-components=1
fi

if [ "$GOT_BIN" -eq 0 ]; then
    say "配置 Go 编译环境..."
    GO_BIN=""
    check_go() {
        local cand="$1" g ver maj rest min
        if [ -x "$cand" ]; then g="$cand"; else g="$(command -v "$cand" 2>/dev/null || true)"; fi
        [ -n "$g" ] && [ -x "$g" ] || return 1
        ver="$("$g" version 2>/dev/null | awk '{print $3}' | sed 's/^go//')"
        maj="${ver%%.*}"; rest="${ver#*.}"; min="${rest%%.*}"
        if [ "${maj:-0}" -gt 1 ] 2>/dev/null || { [ "${maj:-0}" -eq 1 ] 2>/dev/null && [ "${min:-0}" -ge 23 ] 2>/dev/null; }; then
            GO_BIN="$g"; return 0
        fi
        return 1
    }
    for g in go /usr/local/go/bin/go /www/server/golang/go/bin/go; do
        check_go "$g" && break
    done
    if [ -z "$GO_BIN" ]; then
        say "服务器无 Go >= 1.23，临时下载官方 Go 工具链（仅用于本次编译，结束后自动删除）..."
        download_url "https://go.dev/dl/go1.23.10.linux-${ARCH}.tar.gz" "$TMP_DIR/go.tar.gz" || \
        download_url "https://golang.google.cn/dl/go1.23.10.linux-${ARCH}.tar.gz" "$TMP_DIR/go.tar.gz" || die "Go 工具链下载失败"
        mkdir -p "$TMP_DIR/goroot"
        tar -xzf "$TMP_DIR/go.tar.gz" -C "$TMP_DIR/goroot"
        GO_BIN="$TMP_DIR/goroot/go/bin/go"
    fi
    say "使用 $($GO_BIN version) 编译静态二进制..."
    (cd "$SRC_EXTRACTED/kwafd" && CGO_ENABLED=0 GOPROXY="https://goproxy.cn,https://proxy.golang.org,direct" "$GO_BIN" build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$BIN_TMP" .) || die "Go 编译失败"
    chmod 755 "$BIN_TMP"
    ok "源码编译完成（$("$BIN_TMP" --version)）"
fi

if [ -f "$BIN_PATH" ]; then
    cp -a "$BIN_PATH" "$BIN_PATH.bak.$(date +%Y%m%d%H%M%S)"
fi
install -m 755 "$BIN_TMP" "$BIN_PATH.new"
mv -f "$BIN_PATH.new" "$BIN_PATH"
ok "核心程序已安装到 $BIN_PATH"

# [3/7] OWASP CRS 规则库
say "[3/7] 准备 OWASP CRS 4.18.0 规则库..."
if [ ! -f "$CRS_DIR/rules/REQUEST-901-INITIALIZATION.conf" ] || [ "$UPDATE_CRS" -eq 1 ]; then
    if [ -d "$CRS_DIR" ] && [ -n "$(ls -A "$CRS_DIR" 2>/dev/null)" ]; then
        cp -a "$CRS_DIR" "$KWAF_HOME/backups/crs_$(date +%Y%m%d%H%M%S)"
    fi
    download_url "https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.18.0.tar.gz" "$TMP_DIR/crs.tar.gz" || die "OWASP CRS 规则库下载失败"
    mkdir -p "$TMP_DIR/crs_unpack" "$CRS_DIR"
    tar -xzf "$TMP_DIR/crs.tar.gz" -C "$TMP_DIR/crs_unpack" --strip-components=1
    KEEP_SETUP=""
    [ -f "$CRS_DIR/crs-setup.conf" ] && KEEP_SETUP="$TMP_DIR/crs-setup.keep" && cp -a "$CRS_DIR/crs-setup.conf" "$KEEP_SETUP"
    cp -a "$TMP_DIR/crs_unpack/." "$CRS_DIR/"
    if [ -n "$KEEP_SETUP" ]; then
        cp -a "$KEEP_SETUP" "$CRS_DIR/crs-setup.conf"
    elif [ ! -f "$CRS_DIR/crs-setup.conf" ]; then
        cp "$CRS_DIR/crs-setup.conf.example" "$CRS_DIR/crs-setup.conf"
    fi
    chmod -R a+rX "$CRS_DIR"
    ok "OWASP CRS 4.18.0 安装完成"
else
    ok "已存在 CRS 规则库，保留原规则与自定义配置（在线更新可运行 kwaf crs）"
fi

# 安装开源社区规则（国内 CMS 高危专杀，明文公开；不覆盖用户已修改的同名文件）
if [ -d "$SRC_EXTRACTED/plugin/kwaf/rules/community" ]; then
    for f in "$SRC_EXTRACTED"/plugin/kwaf/rules/community/*.conf; do
        [ -f "$f" ] || continue
        base="$(basename "$f")"
        if [ ! -f "$KWAF_HOME/rules/custom/$base" ]; then
            cp -f "$f" "$KWAF_HOME/rules/custom/$base"
            chmod 644 "$KWAF_HOME/rules/custom/$base"
        fi
    done
fi

# [4/7] GeoIP 数据库
say "[4/7] 准备 GeoIP 归属地数据库（DB-IP City Lite）..."
mkdir -p "$GEOIP_DIR"
if [ -s "$GEOIP_MMD" ]; then
    ok "GeoIP 数据库已存在，跳过下载"
else
    MONTHS="$(python3 -c 'import datetime; d=datetime.date.today(); print(d.strftime("%Y-%m")); p=(d.replace(day=1)-datetime.timedelta(days=1)).strftime("%Y-%m"); print(p)')"
    GEO_OK=0
    while read -r m; do
        [ -z "$m" ] && continue
        if download_url "https://download.db-ip.com/free/dbip-city-lite-${m}.mmdb.gz" "$TMP_DIR/dbip.mmdb.gz" && gzip -t "$TMP_DIR/dbip.mmdb.gz" 2>/dev/null; then
            gunzip -c "$TMP_DIR/dbip.mmdb.gz" > "$GEOIP_MMD.tmp"
            mv -f "$GEOIP_MMD.tmp" "$GEOIP_MMD"
            chmod 644 "$GEOIP_MMD"
            GEO_OK=1
            ok "GeoIP 数据库（${m} 版）安装完成"
            break
        fi
        warn "下载 ${m} 版 GeoIP 库未成功，尝试备用月份..."
    done <<< "$MONTHS"
    [ "$GEO_OK" -eq 0 ] && warn "GeoIP 暂未下载成功（不影响攻击拦截，仅影响归属地显示，可稍后重跑本安装命令补齐）"
fi

# [5/7] systemd 服务与启动
say "[5/7] 配置 systemd 系统服务..."
mkdir -p "${PREFIX}/etc/systemd/system"
cat > "${PREFIX}/etc/systemd/system/kwafd.service" <<EOF
[Unit]
Description=KWAF Core WAF Service
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=15

[Service]
Type=simple
ExecStart=${BIN_PATH}
Restart=always
RestartSec=2
OOMScoreAdjust=-500
LimitNOFILE=65535
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

if [ -z "$PREFIX" ]; then
    systemctl daemon-reload
    systemctl enable kwafd.service >/dev/null 2>&1 || true
    # 写入手动重启宽限标记，防止看门狗在 kwafd 优雅退出交还端口的几秒内误判故障取消 restart 任务
    touch /run/kwaf_manual_restart 2>/dev/null || true
    systemctl restart kwafd.service || die "kwafd 启动失败，可执行 journalctl -u kwafd -n 50 查看原因"
    touch /run/kwaf_manual_restart 2>/dev/null || true

    HEALTHY=0
    for i in $(seq 1 15); do
        if [ -S /run/kwaf/kwafd.sock ] && python3 - <<'PY' >/dev/null 2>&1
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
s.connect("/run/kwaf/kwafd.sock")
s.sendall(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
d = s.recv(4096).decode("utf-8", "replace")
s.close()
sys.exit(0 if "200" in d.split("\r\n", 1)[0] else 1)
PY
        then
            HEALTHY=1; break
        fi
        sleep 1
    done
    [ "$HEALTHY" -eq 1 ] && ok "kwafd 核心服务已启动并通过健康检查（默认未抢占 80/443，现有网站不受影响）" || warn "服务已启动但健康检查暂未就绪，请执行 kwaf status 查看"
else
    say "沙箱模式（--prefix ${PREFIX}）：已生成服务配置，跳过 systemctl 启动"
fi

# [6/7] 宝塔插件与 kwaf 终端命令
say "[6/7] 安装宝塔插件与 kwaf 终端命令..."
mkdir -p "$KWAF_HOME/scripts"
cp -f "$SRC_EXTRACTED/plugin/kwaf/kwaf.sh" "$KWAF_HOME/kwaf.sh"
cp -f "$SRC_EXTRACTED"/plugin/kwaf/scripts/*.sh "$KWAF_HOME/scripts/"
for sf in "$SRC_EXTRACTED"/plugin/kwaf/scripts/*.py; do
    if [ -f "$sf" ]; then cp -f "$sf" "$KWAF_HOME/scripts/"; fi
done
if [ -f "$SRC_EXTRACTED/plugin/kwaf/kwaf_menu.py" ]; then
    cp -f "$SRC_EXTRACTED/plugin/kwaf/kwaf_menu.py" "$KWAF_HOME/kwaf_menu.py"
    chmod 755 "$KWAF_HOME/kwaf_menu.py"
fi
chmod 700 "$KWAF_HOME/kwaf.sh" "$KWAF_HOME/scripts" "$KWAF_HOME"/scripts/*.sh
chmod 700 "$KWAF_HOME"/scripts/*.py 2>/dev/null || true
mkdir -p "${PREFIX}/usr/bin"
ln -sf "$KWAF_HOME/kwaf.sh" "${PREFIX}/usr/bin/kwaf"
ok "终端命令已就绪：输入 kwaf 即可打开管理菜单"

HAS_PANEL=0
if [ -d "${PREFIX}/www/server/panel/plugin" ]; then
    HAS_PANEL=1
fi

if [ "$NO_PANEL" -eq 0 ] && [ "$HAS_PANEL" -eq 1 ]; then
    if [ -d "$PLUGIN_HOME" ] && [ -n "$(ls -A "$PLUGIN_HOME" 2>/dev/null)" ]; then
        BK_DIR="$KWAF_HOME/backups/plugin_$(date +%Y%m%d%H%M%S)"
        mkdir -p "$BK_DIR"
        cp -a "$PLUGIN_HOME/." "$BK_DIR/" 2>/dev/null || true
    fi
    mkdir -p "$PLUGIN_HOME"
    (cd "$SRC_EXTRACTED/plugin/kwaf" && tar --exclude='__pycache__' -cf - .) | (cd "$PLUGIN_HOME" && tar -xf -)
    chmod 755 "$PLUGIN_HOME"/*.sh 2>/dev/null || true
    chmod 644 "$PLUGIN_HOME"/*.py "$PLUGIN_HOME"/*.json "$PLUGIN_HOME"/*.html 2>/dev/null || true

    if [ -z "$PREFIX" ]; then
        bash "$PLUGIN_HOME/install.sh" || warn "插件初始化部分步骤未完成，可手动执行 bash $PLUGIN_HOME/install.sh 重试"
        ok "宝塔插件已安装，登录宝塔面板左侧菜单点击「KWAF」进入后台"
    else
        say "沙箱模式：已复制插件文件到 $PLUGIN_HOME（跳过宝塔菜单注入）"
    fi
else
    warn "未安装宝塔插件（--no-panel 或 ${PREFIX}/www/server/panel 未检测到），核心与 CLI 仍可用"
fi

# 可选接管指定站点
if [ -n "$TAKEOVER_SITES" ] && [ -z "$PREFIX" ]; then
    for site in $TAKEOVER_SITES; do
        say "开启并接管站点: $site"
        python3 - "$site" <<'PY' || warn "站点开启失败，可在宝塔 KWAF 面板手动开启"
import sys, json, socket, http.client

class U(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost")
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect("/run/kwaf/kwafd.sock")

u = U()
body = json.dumps({"name": sys.argv[1], "mode": "block"})
u.request("POST", "/api/site/enable", body=body, headers={"Content-Type": "application/json"})
r = u.getresponse()
d = r.read().decode()
print(d)
sys.exit(0 if r.status == 200 and '"ok":true' in d.replace(" ", "") else 1)
PY
    done
fi

# [7/7] 完成提示
echo
echo -e "${C_G}============================================================${C_N}"
echo -e "${C_G}   KWAF 安装/升级完成！（免费开源 · Apache-2.0）${C_N}"
echo -e "${C_G}============================================================${C_N}"
echo -e "  程序目录 : $KWAF_HOME"
echo -e "  规则库   : $CRS_DIR (OWASP CRS 4.18.0)"
echo -e "  终端管理 : ${C_B}kwaf${C_N}   （如 kwaf status / kwaf restart / kwaf emergency）"
if [ "$NO_PANEL" -eq 0 ] && [ "$HAS_PANEL" -eq 1 ]; then
echo -e "  面板入口 : 宝塔面板 -> 左侧菜单「KWAF」"
echo -e "  开启防护 : 在「站点防护」点击开启（默认拦截模式；怕误伤可先切观察模式）"
fi
echo -e "  卸载方法 : 终端执行 ${C_B}kwaf uninstall${C_N} 或面板「全局设置 → 卸载 KWAF」"
echo -e "${C_G}============================================================${C_N}"

# 安装后只做只读冲突检测（绝不自动隔离官方 WAF，需用户在面板或 kwaf conflicts 手动确认）
if [ -z "${PREFIX:-}" ] && [ -x "$KWAF_HOME/kwafd" ]; then
    "$KWAF_HOME/kwafd" --conflict-status >/tmp/.kwaf_csum_$$.json 2>/dev/null || true
    if [ -s /tmp/.kwaf_csum_$$.json ]; then
        python3 - /tmp/.kwaf_csum_$$.json <<'PY' || true
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8")).get("summary") or {}
except Exception:
    d = {}
if d.get("btwaf_hooks_active"):
    print("\033[33m[冲突提示] 检测到宝塔官方 WAF（btwaf）的 Nginx 钩子仍在挂载（仅关闭面板开关也会残留 Lua 钩子）。\033[0m")
    print("  KWAF 不会自动隔离它。您可选择：")
    print("  1) 手动处理：运行 kwaf conflicts manual 查看备份+摘除钩子命令；")
    print("  2) 实验性自动隔离备份（需手动输入口令确认，失败自动回滚）：kwaf conflicts quarantine")
    print("     或面板「全局设置 → 冲突检测」操作；日后卸载 KWAF 时也可选择恢复。")
elif d.get("btwaf_quarantined"):
    print("\033[36m[冲突提示] 官方 WAF 钩子此前已由 KWAF 隔离备份，可随时通过 kwaf conflicts restore 恢复。\033[0m")
PY
    fi
    rm -f /tmp/.kwaf_csum_$$.json
fi

# [附加] 安装外部看门狗（systemd timer 每 5 秒巡检，异常秒级交还 80/443 给 Nginx）
if [ -z "${PREFIX:-}" ] && [ -f "$KWAF_HOME/scripts/install_watchdog.sh" ]; then
    bash "$KWAF_HOME/scripts/install_watchdog.sh" install || warn "看门狗安装未完成，可手动执行 bash $KWAF_HOME/scripts/install_watchdog.sh install"
fi
