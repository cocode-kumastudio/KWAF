#!/bin/bash
# KWAF CLI 子脚本：安全停止核心服务（先交还 80/443 端口，避免网站断连）
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

warn "注意：KWAF 接管了网站的 80/443 端口。"
warn "本脚本会先恢复 Nginx 原始配置并交还端口，再停止 kwafd，网站将转为直连运行（暂时无 WAF 防护）。"
if [ "$1" != "-y" ] && [ "$1" != "--yes" ]; then
    read -r -p "确认停止 KWAF 并恢复网站直连？(y/N): " ans
    case "$ans" in y|Y|yes|YES) ;; *) echo "已取消"; exit 0 ;; esac
fi

if [ -S "$KWAF_SOCK" ]; then
    info "正在交还 80/443 端口并恢复原 Nginx 配置..."
    kwaf_api POST /api/protection/disable_all '{"clear_bans":false}'
    if [ "$API_CODE" != "200" ]; then
        err "交还端口失败（HTTP $API_CODE）：$API_BODY"
        err "为保护网站访问，本次未停止服务。可先尝试 kwaf emergency 排查原因。"
        exit 1
    fi
    ok "Nginx 原配置已恢复"
fi

systemctl stop "$KWAF_SVC"
ok "kwafd 已停止，网站当前为直连模式。重新启用请执行 kwaf start 后 kwaf reconcile"
