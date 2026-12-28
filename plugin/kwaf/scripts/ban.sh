#!/bin/bash
# KWAF CLI 子脚本：IP 封禁管理
# 用法：
#   kwaf ban                       交互菜单
#   kwaf ban list                  查看封禁列表
#   kwaf ban add <IP> [秒数]       封禁 IP（默认 86400 秒，-1 为永久）
#   kwaf ban del <IP>              解封 IP
#   kwaf ban clear [auto|all]      清理自动临时封禁（默认 auto）或全部封禁（all）
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

ban_list() {
    kwaf_api GET /api/bans
    if [ "$API_CODE" != "200" ]; then
        err "获取封禁列表失败：$API_BODY"
        return 1
    fi
    echo "$API_BODY" | python3 -c '
import sys, json, time
bans = json.load(sys.stdin).get("bans") or []
if not bans:
    print("当前封禁列表为空。")
else:
    now = int(time.time())
    print("%-5s %-20s %-12s %-10s %-12s %s" % ("序号", "IP 地址", "归属地", "类型", "剩余时间", "原因"))
    print("-" * 88)
    for i, b in enumerate(bans, 1):
        exp = b.get("expires_at", 0)
        if not exp or exp <= 0:
            rem_s = "永久"
        else:
            s = max(0, int(exp) - now)
            rem_s = ("%d分%d秒" % (s // 60, s % 60)) if s < 3600 else ("%d小时%d分" % (s // 3600, (s % 3600) // 60) if s < 86400 else "%d天" % (s // 86400))
        print("%-5s %-20s %-12s %-10s %-12s %s" % (i, b.get("ip",""), (b.get("loc") or "-")[:10], b.get("type",""), rem_s, str(b.get("reason",""))[:28]))
'
}

ban_add() {
    local ip="$1" sec="${2:-86400}"
    if [ -z "$ip" ]; then
        read -r -p "请输入要封禁的 IP: " ip
    fi
    [ -z "$ip" ] && { err "IP 不能为空"; return 1; }
    kwaf_api POST /api/bans/add "$(python3 -c 'import sys,json; print(json.dumps({"ip":sys.argv[1],"seconds":int(sys.argv[2]),"reason":"终端 kwaf 命令手动封禁"}))' "$ip" "$sec")"
    if [ "$API_CODE" = "200" ]; then
        ok "已封禁 $ip（时长 ${sec} 秒，0/-1 表示永久）"
    else
        err "封禁失败：$API_BODY"
        return 1
    fi
}

ban_del() {
    local ip="$1"
    if [ -z "$ip" ]; then
        read -r -p "请输入要解封的 IP: " ip
    fi
    [ -z "$ip" ] && { err "IP 不能为空"; return 1; }
    kwaf_api POST /api/bans/remove "$(python3 -c 'import sys,json; print(json.dumps({"ip":sys.argv[1]}))' "$ip")"
    if [ "$API_CODE" = "200" ] && echo "$API_BODY" | json_get ok | grep -q true; then
        ok "已解封 $ip"
    else
        warn "$(echo "$API_BODY" | json_get msg)"
    fi
}

ban_clear() {
    local mode="${1:-auto}"
    kwaf_api POST /api/bans/clear "{\"mode\":\"$mode\"}"
    if [ "$API_CODE" = "200" ]; then
        ok "$(echo "$API_BODY" | json_get msg)"
    else
        err "清理失败：$API_BODY"
        return 1
    fi
}

case "${1:-menu}" in
    list) ban_list ;;
    add)  ban_add "$2" "${3:-86400}" ;;
    del|remove|unban) ban_del "$2" ;;
    clear) ban_clear "${2:-auto}" ;;
    menu|*)
        while true; do
            echo
            echo -e "${C_BOLD}-------- IP 封禁管理 --------${C_RESET}"
            echo "  1) 查看当前封禁列表"
            echo "  2) 手动封禁 IP"
            echo "  3) 解封指定 IP"
            echo "  4) 清理自动临时封禁（保留手动封禁）"
            echo "  5) 清空全部封禁（含手动封禁）"
            echo "  0) 返回上级"
            read -r -p "请输入编号: " bidx
            case "$bidx" in
                1) ban_list ;;
                2) ban_add "" "86400" ;;
                3) ban_del "" ;;
                4) ban_clear auto ;;
                5) read -r -p "确认清空全部封禁？(y/N): " yes; [ "$yes" = "y" ] || [ "$yes" = "Y" ] && ban_clear all ;;
                0|q|Q|"") break ;;
                *) warn "无效编号" ;;
            esac
            if [ -n "$BASH_VERSION" ] && [ ! -t 0 ]; then break; fi
        done
        ;;
esac
