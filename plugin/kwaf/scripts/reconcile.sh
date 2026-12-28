#!/bin/bash
# KWAF CLI 子脚本：同步新站点端口 / 重新接管 80/443
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

info "正在扫描宝塔站点并同步 KWAF 端口接管配置（自动 nginx -t 校验，失败自动回滚）..."
if systemctl is-active --quiet "$KWAF_SVC"; then
    kwaf_api POST /api/nginx/reconcile '{}'
    if [ "$API_CODE" = "200" ]; then
        ok "站点端口同步与接管完成"
        echo "$API_BODY" | python3 -m json.tool 2>/dev/null || echo "$API_BODY"
    else
        err "同步失败（HTTP $API_CODE）：$API_BODY"
        exit 1
    fi
else
    warn "kwafd 未在运行，先启动服务..."
    systemctl start "$KWAF_SVC"
    sleep 2
    kwaf_api POST /api/nginx/reconcile '{}'
    if [ "$API_CODE" = "200" ]; then
        ok "kwafd 已启动并完成端口接管"
    else
        err "端口接管失败：$API_BODY"
        exit 1
    fi
fi
