#!/bin/bash
# KWAF CLI 子脚本：在线更新 OWASP CRS 规则库并热加载（失败自动回滚）
# 用法：
#   kwaf crs             交互输入版本（默认最新 release）
#   kwaf crs 4.18.0      直接更新/切换到指定 CRS 版本
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

CRS_DIR="$KWAF_HOME/crs"
BACKUP_DIR="$KWAF_HOME/backups/crs_$(date +%Y%m%d_%H%M%S)"
VER="${1:-}"
AUTO_MODE=0
case "$VER" in
    auto|--auto|latest|--non-interactive) VER=""; AUTO_MODE=1 ;;
esac

if [ -z "$VER" ] && [ "$AUTO_MODE" -eq 0 ] && [ -t 0 ]; then
    read -r -p "请输入要安装的 CRS 版本号（如 4.18.0，直接回车拉取 GitHub 最新正式版）: " VER || true
fi

TMP_DIR="$(mktemp -d /tmp/kwaf_crs_update.XXXXXX)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

if [ -z "$VER" ]; then
    info "正在查询 OWASP CRS 最新正式版..."
    VER="$(python3 - <<'PY'
import urllib.request, json
try:
    d = json.load(urllib.request.urlopen("https://api.github.com/repos/coreruleset/coreruleset/releases/latest", timeout=15))
    print(d.get("tag_name", "v4.18.0").lstrip("v"))
except Exception:
    print("4.18.0")
PY
)"
fi
VER="${VER#v}"
if ! echo "$VER" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    err "版本号格式不正确：$VER（应为 x.y.z，例如 4.18.0）"
    exit 1
fi

URL="https://github.com/coreruleset/coreruleset/archive/refs/tags/v${VER}.tar.gz"
info "下载 OWASP CRS v${VER} ..."
if command -v curl >/dev/null 2>&1; then
    curl -fL --connect-timeout 15 --max-time 180 -o "$TMP_DIR/crs.tar.gz" "$URL" || { err "下载失败，请检查服务器外网连接"; exit 1; }
else
    python3 -c 'import urllib.request,sys; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' "$URL" "$TMP_DIR/crs.tar.gz" || { err "下载失败"; exit 1; }
fi

mkdir -p "$TMP_DIR/unpack"
tar -xzf "$TMP_DIR/crs.tar.gz" -C "$TMP_DIR/unpack" --strip-components=1
if [ ! -d "$TMP_DIR/unpack/rules" ] || [ ! -f "$TMP_DIR/unpack/rules/REQUEST-901-INITIALIZATION.conf" ]; then
    err "压缩包内容校验失败：未找到 CRS rules 目录"
    exit 1
fi

info "备份当前 CRS 规则目录到 $BACKUP_DIR ..."
mkdir -p "$BACKUP_DIR"
[ -d "$CRS_DIR" ] && cp -a "$CRS_DIR" "$BACKUP_DIR/crs"

# 保留用户已有的 crs-setup.conf（若存在）
KEEP_SETUP=""
if [ -f "$CRS_DIR/crs-setup.conf" ]; then
    KEEP_SETUP="$TMP_DIR/crs-setup.conf.keep"
    cp -a "$CRS_DIR/crs-setup.conf" "$KEEP_SETUP"
fi

info "替换规则文件..."
mkdir -p "$CRS_DIR"
cp -a "$TMP_DIR/unpack/." "$CRS_DIR/"
chmod -R a+rX "$CRS_DIR"
if [ -n "$KEEP_SETUP" ]; then
    cp -a "$KEEP_SETUP" "$CRS_DIR/crs-setup.conf"
elif [ -f "$CRS_DIR/crs-setup.conf.example" ] && [ ! -f "$CRS_DIR/crs-setup.conf" ]; then
    cp -a "$CRS_DIR/crs-setup.conf.example" "$CRS_DIR/crs-setup.conf"
fi

info "更新前自动执行正常业务流量回放预检（不影响当前线上运行规则）..."
kwaf_api POST /api/rules/precheck '{}'
PRECHECK_OK="$(echo "$API_BODY" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin)
    print("yes" if d.get("passed") else "no")
except Exception:
    print("no")' 2>/dev/null)"
if [ "$PRECHECK_OK" != "yes" ]; then
    PRE_MSG="$(echo "$API_BODY" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin)
    print(d.get("message") or d.get("error") or "")
except Exception:
    pass' 2>/dev/null)"
    if [ -z "$PRE_MSG" ]; then PRE_MSG="$API_BODY"; fi
    err "回放预检未通过，已自动回滚恢复原 CRS 规则（线上规则未切换、网站未受影响）：$PRE_MSG"
    if [ -d "$BACKUP_DIR/crs" ]; then
        rm -rf "$CRS_DIR"
        cp -a "$BACKUP_DIR/crs" "$CRS_DIR"
        ok "原 CRS 规则文件已完整恢复"
    fi
    exit 1
fi

info "回放预检通过，触发规则引擎热编译（无需重启服务）..."
kwaf_api POST /api/config '{}'
if [ "$API_CODE" = "200" ]; then
    ok "OWASP CRS 已更新至 v${VER} 并热加载成功"
    [ -d "$BACKUP_DIR/crs" ] && info "旧规则备份保留在：$BACKUP_DIR/crs"
else
    err "新规则编译失败（HTTP $API_CODE）：$API_BODY"
    if [ -d "$BACKUP_DIR/crs" ]; then
        warn "正在自动回滚旧规则..."
        rm -rf "$CRS_DIR"
        cp -a "$BACKUP_DIR/crs" "$CRS_DIR"
        kwaf_api POST /api/config '{}'
        [ "$API_CODE" = "200" ] && ok "已回滚并恢复原规则" || err "回滚加载异常，请执行 kwaf restart"
    fi
    exit 1
fi
