#!/bin/bash
# KWAF CLI 子脚本：重启核心服务并做健康检查
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

info "正在重启 kwafd 核心服务..."
touch /run/kwaf_manual_restart 2>/dev/null || true
trap 'rm -f /run/kwaf_manual_restart 2>/dev/null' EXIT
systemctl restart "$KWAF_SVC"
sleep 2
if systemctl is-active --quiet "$KWAF_SVC"; then
    ok "kwafd 重启成功"
    for i in 1 2 3 4 5; do
        kwaf_api GET /api/health
        [ "$API_CODE" = "200" ] && break
        sleep 1
    done
    if [ "$API_CODE" = "200" ]; then
        ok "引擎健康检查通过，防护已生效"
    else
        warn "服务进程在运行，但健康接口尚未响应，请执行 kwaf status 检查"
    fi
else
    err "kwafd 重启失败，最近日志如下："
    journalctl -u "$KWAF_SVC" -n 30 --no-pager
    exit 1
fi
