#!/bin/bash
# KWAF CLI 子脚本：启动核心服务
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

info "正在启动 kwafd 核心服务..."
systemctl start "$KWAF_SVC"
sleep 2
if systemctl is-active --quiet "$KWAF_SVC"; then
    ok "kwafd 启动成功"
    kwaf_api GET /api/health
    if [ "$API_CODE" = "200" ]; then
        ok "引擎健康检查通过"
    else
        warn "服务已启动但健康接口暂未就绪，可稍后执行 kwaf status 查看"
    fi
    # 若配置中存在已启用站点但端口未接管，提示可一键重同步
    if [ -x "$NGINX_BIN" ] && ! ss -lnt 2>/dev/null | grep -q ':80 '; then
        warn "检测到 80 端口当前无人监听，如需恢复接管请执行：kwaf reconcile"
    fi
else
    err "kwafd 启动失败，最近日志如下："
    journalctl -u "$KWAF_SVC" -n 20 --no-pager
    exit 1
fi
