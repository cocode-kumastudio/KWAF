#!/bin/bash
# KWAF CLI 子脚本：终端一键卸载 KWAF（先恢复 Nginx 交还端口，再清理服务、菜单与文件）
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

echo -e "${C_RED}${C_BOLD}==================== 卸载 KWAF 确认 ====================${C_RESET}"
echo " 卸载将执行："
echo "  1. 交还 80/443 端口并从备份恢复全部 Nginx 原配置（自动 nginx -t 与 reload）"
echo "  2. 停止并注销 kwafd 系统服务，移除宝塔左侧 KWAF 菜单"
echo "  3. 删除插件目录、/www/server/kwaf（含程序/规则/日志）、运行目录与 /usr/bin/kwaf 命令"
echo " 宝塔面板本身、网站程序文件与数据库均不受影响。"
echo -e "${C_RED}=======================================================${C_RESET}"
read -r -p "请输入「确认卸载」四个字继续（其他输入取消）: " confirm
if [ "$confirm" != "确认卸载" ]; then
    echo "口令不匹配，已取消卸载。"
    exit 0
fi

PLUGIN_UNINSTALL="/www/server/panel/plugin/kwaf/uninstall.sh"
if [ -f "$PLUGIN_UNINSTALL" ]; then
    info "调用插件安全卸载脚本（先交还端口再后台清理）..."
    rm -f /usr/bin/kwaf
    bash "$PLUGIN_UNINSTALL"
    ok "卸载已启动，后台约 5–10 秒完成全部清理"
    exit 0
fi

# 兜底：插件目录已不存在时直接在本进程完成卸载
warn "未找到插件目录内的 uninstall.sh，使用内置流程直接卸载..."
if [ -S "$KWAF_SOCK" ]; then
    kwaf_api POST /api/protection/disable_all '{"clear_bans":true}'
    if [ "$API_CODE" != "200" ]; then
        err "恢复 Nginx 原配置失败（HTTP $API_CODE），已中止卸载以保护网站访问。"
        exit 1
    fi
fi
systemctl stop "$KWAF_SVC" 2>/dev/null || true
systemctl disable "$KWAF_SVC" 2>/dev/null || true
rm -f /etc/systemd/system/kwafd.service
systemctl daemon-reload 2>/dev/null || true
if [ -f "$KWAF_HOME/kwaf_menu.py" ]; then
    python3 "$KWAF_HOME/kwaf_menu.py" restore || true
fi
rm -rf /www/server/panel/plugin/kwaf "$KWAF_HOME" /run/kwaf
rm -f /www/server/panel/vhost/nginx/00-kwaf-realip.conf /usr/bin/kwaf
if [ -x "$NGINX_BIN" ] && "$NGINX_BIN" -t 2>/dev/null; then
    "$NGINX_BIN" -s reload 2>/dev/null || true
fi
ok "KWAF 已彻底卸载，Nginx 已恢复直连"
