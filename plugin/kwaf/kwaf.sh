#!/bin/bash
# KWAF 终端管理入口脚本（类似宝塔 bt 命令）
# 用法：
#   kwaf                打开交互式编号菜单，输入编号运行对应的 scripts/*.sh
#   kwaf <命令> [参数]  直接执行对应的 sh 脚本（支持子命令名、编号或别名）
#   kwaf help           查看命令帮助

KWAF_HOME="/www/server/kwaf"
SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
# 若通过 /usr/bin/kwaf 软链接调用，优先使用正式安装目录
if [ -d "$KWAF_HOME/scripts" ]; then
    SCRIPT_DIR="$KWAF_HOME/scripts"
else
    SCRIPT_DIR="$SELF_DIR/scripts"
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "检测到非 root 用户执行 kwaf，部分操作可能权限不足，建议使用：sudo kwaf"
fi

if [ -t 1 ]; then
    G='\033[32m'; Y='\033[33m'; C='\033[36m'; R='\033[31m'; B='\033[1m'; N='\033[0m'
else
    G=''; Y=''; C=''; R=''; B=''; N=''
fi

# 编号与命令名统一映射到具体 sh 脚本文件
resolve_script() {
    case "$1" in
        1|status|st|状态)              echo "status.sh" ;;
        2|restart|重启)                echo "restart.sh" ;;
        3|start|启动)                  echo "start.sh" ;;
        4|stop|停止)                   echo "stop.sh" ;;
        5|emergency|esc|应急)          echo "emergency.sh" ;;
        6|reconcile|sync|同步)         echo "reconcile.sh" ;;
        7|mode|模式)                   echo "mode.sh" ;;
        8|ban|封禁)                    echo "ban.sh" ;;
        9|logs|log|日志)               echo "logs.sh" ;;
        10|crs|update-crs|规则)        echo "crs_update.sh" ;;
        11|uninstall|卸载)             echo "uninstall.sh" ;;
        12|conflicts|conflict|waf-check|冲突) echo "conflicts.sh" ;;
        *)                             echo "" ;;
    esac
}

print_menu() {
    clear 2>/dev/null || true
    echo -e "${C}============================================================${N}"
    echo -e "${B}   KWAF 终端管理工具  ·  宝塔原生 Web 应用防火墙${N}"
    echo -e "${C}   输入对应编号直接执行对应脚本，也可在命令后接命令名快捷执行${N}"
    echo -e "${C}============================================================${N}"
    echo -e "  ${B}服务与状态${N}"
    echo -e "    ${G}1${N}) 查看运行状态        -> scripts/status.sh"
    echo -e "    ${G}2${N}) 重启核心服务        -> scripts/restart.sh"
    echo -e "    ${G}3${N}) 启动核心服务        -> scripts/start.sh"
    echo -e "    ${G}4${N}) 停止服务并交还端口  -> scripts/stop.sh"
    echo -e "  ${B}防护与应急${N}"
    echo -e "    ${G}5${N}) 一键应急关闭并恢复 Nginx -> scripts/emergency.sh"
    echo -e "    ${G}6${N}) 同步新站点/重新接管端口  -> scripts/reconcile.sh"
    echo -e "    ${G}7${N}) 站点防护模式切换(拦截/观察/关闭) -> scripts/mode.sh"
    echo -e "    ${G}8${N}) IP 封禁管理(封禁/解封/清理)     -> scripts/ban.sh"
    echo -e "  ${B}日志、规则与维护${N}"
    echo -e "    ${G}9${N}) 查看实时攻击日志(Ctrl+C退出)   -> scripts/logs.sh"
    echo -e "    ${G}10${N}) 在线更新 OWASP CRS 规则库     -> scripts/crs_update.sh"
    echo -e "    ${G}12${N}) 冲突检测与官方WAF隔离/恢复(实验) -> scripts/conflicts.sh"
    echo -e "    ${R}11${N}) 一键卸载 KWAF(安全恢复Nginx)   -> scripts/uninstall.sh"
    echo -e "  ${C}q / 0) 退出${N}"
    echo -e "${C}============================================================${N}"
}

print_help() {
    cat <<EOF
KWAF 命令行管理工具（类似宝塔 bt）
  kwaf                         进入编号交互菜单
  kwaf <编号|命令> [参数...]   直接执行对应的 .sh 脚本

快捷命令：
  kwaf status | kwaf 1         查看服务、引擎、CRS、站点与封禁状态
  kwaf restart | kwaf 2        重启 kwafd 核心服务
  kwaf start   | kwaf 3        启动 kwafd 核心服务
  kwaf stop    | kwaf 4        安全停止（先交还 80/443 再停服务）
  kwaf emergency | kwaf 5      应急关闭防护并恢复 Nginx 直连
  kwaf reconcile | kwaf 6      同步新站点端口 / 恢复接管 80/443
  kwaf mode [站点 模式]        切换站点防护模式（block/observe/off）
  kwaf ban [list|add|del|clear] IP 封禁管理
  kwaf logs [-n 行数]          实时查看攻击日志
  kwaf crs [版本号]            在线更新 OWASP CRS 规则并热加载
  kwaf conflicts [scan] [--deep]  检测官方 WAF / ModSecurity / 端口 / Lua 指令等冲突
  kwaf conflicts quarantine    手动确认后隔离备份官方 WAF 钩子（实验性，失败自动回滚）
  kwaf conflicts restore       手动确认后恢复已隔离的官方 WAF 钩子
  kwaf conflicts manual        查看手动关闭官方 WAF Nginx 钩子的命令教程
  kwaf uninstall [--no-restore-conflicts]  终端卸载 KWAF（默认询问是否恢复已隔离的官方 WAF）
EOF
}

# 带参数：直接定位并运行对应的 sh 脚本（不进入菜单循环）
if [ $# -gt 0 ]; then
    case "$1" in
        help|-h|--help|h) print_help; exit 0 ;;
    esac
    sfile="$(resolve_script "$1")"
    if [ -z "$sfile" ]; then
        echo -e "${R}未知命令：$1${N}" >&2
        print_help
        exit 1
    fi
    shift
    if [ ! -f "$SCRIPT_DIR/$sfile" ]; then
        echo -e "${R}找不到脚本文件：$SCRIPT_DIR/$sfile（请先运行插件 install.sh 或重新部署 CLI 脚本）${N}" >&2
        exit 1
    fi
    exec bash "$SCRIPT_DIR/$sfile" "$@"
fi

# 无参数：循环显示编号菜单，选编号后运行对应的 sh 脚本并返回菜单
while true; do
    print_menu
    read -r -p "请输入对应编号进行操作(输入 q 退出): " choice
    case "$choice" in
        q|Q|quit|exit|0|"") echo "已退出 KWAF 终端工具"; exit 0 ;;
    esac
    sfile="$(resolve_script "$choice")"
    if [ -z "$sfile" ] || [ ! -f "$SCRIPT_DIR/$sfile" ]; then
        echo -e "${R}请输入正确的菜单编号或命令名（按回车继续）${N}"
        read -r _ || break
        continue
    fi
    echo
    bash "$SCRIPT_DIR/$sfile"
    # 非交互终端（管道一次性输入编号）执行完一轮后自动退出，避免无限等待 EOF
    if [ ! -t 0 ]; then
        exit 0
    fi
    read -r -p $'\n'"按回车键返回主菜单（输入 q 退出）: " back || exit 0
    case "$back" in q|Q|0) exit 0 ;; esac
done
