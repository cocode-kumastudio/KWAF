#!/bin/bash
# KWAF CLI 子脚本：一键应急关闭防护并恢复 Nginx 原配置（网站立即恢复直连）
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

warn "应急关闭会立即释放 80/443 端口、停止规则检测与封禁，并从备份恢复全部 Nginx 原始配置。"
if [ "$1" != "-y" ] && [ "$1" != "--yes" ]; then
    read -r -p "确认执行应急关闭并恢复 Nginx？(y/N): " ans
    case "$ans" in y|Y|yes|YES) ;; *) echo "已取消"; exit 0 ;; esac
fi

if [ ! -S "$KWAF_SOCK" ]; then
    err "未检测到 KWAF 运行套接字，尝试通过恢复备份配置修复..."
fi

kwaf_api POST /api/protection/disable_all '{"clear_bans":false}'
if [ "$API_CODE" = "200" ]; then
    ok "应急关闭完成：80/443 已交还 Nginx，所有被修改的站点配置已从备份恢复"
    echo "$API_BODY" | python3 -m json.tool 2>/dev/null || echo "$API_BODY"
    info "提示：kwafd 服务仍在后台运行但不接管流量，网站当前直连 Nginx。恢复防护请点击面板「恢复 KWAF 防护」或执行 kwaf reconcile。"
else
    err "应急接口调用失败（HTTP $API_CODE）：$API_BODY"
    exit 1
fi
