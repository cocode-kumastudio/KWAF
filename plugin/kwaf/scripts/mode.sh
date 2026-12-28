#!/bin/bash
# KWAF CLI 子脚本：查看 / 切换站点防护模式（block / observe / off）
# 用法：kwaf mode                     交互选择站点与模式
#       kwaf mode <站点名> <block|observe|off>   直接切换指定站点
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

kwaf_api GET /api/config
if [ "$API_CODE" != "200" ]; then
    err "读取站点配置失败：$API_BODY"
    exit 1
fi

print_sites() {
    echo "$1" | python3 -c '
import sys, json
sites = (json.load(sys.stdin).get("sites") or {})
label = {"block": "拦截模式", "observe": "观察模式", "off": "已关闭"}
for i, (name, s) in enumerate(sites.items(), 1):
    print("%2d) %-30s 当前：%s" % (i, name, label.get(s.get("mode"), s.get("mode"))))
' 
}

set_one() {
    local site="$1" mode="$2"
    kwaf_api POST /api/site/mode "$(python3 -c 'import sys,json; print(json.dumps({"name":sys.argv[1],"mode":sys.argv[2]}))' "$site" "$mode")"
    if [ "$API_CODE" = "200" ]; then
        ok "站点 $site 已切换为 $mode"
    else
        err "切换失败（HTTP $API_CODE）：$API_BODY"
        return 1
    fi
}

if [ $# -ge 2 ]; then
    case "$2" in block|observe|off) set_one "$1" "$2" ;; *) err "模式只能是 block / observe / off"; exit 1 ;; esac
    exit $?
fi

info "当前站点防护模式列表："
print_sites "$API_BODY"
echo
read -r -p "请输入要修改的站点序号（直接回车取消）: " idx
if [ -z "$idx" ]; then
    echo "已取消"
    exit 0
fi
site_name="$(echo "$API_BODY" | python3 -c 'import sys,json; names=list((json.load(sys.stdin).get("sites") or {}).keys()); i=int(sys.argv[1])-1; print(names[i] if 0<=i<len(names) else "")' "$idx" 2>/dev/null)"
if [ -z "$site_name" ]; then
    err "无效的站点序号"
    exit 1
fi

echo "选择 $site_name 的新模式："
echo "  1) block    拦截模式（命中规则返回 403/429，触发自动封禁）"
echo "  2) observe  观察模式（只记录日志不拦截，不触发自动封禁）"
echo "  3) off      关闭该站点防护"
read -r -p "请输入模式序号 [1/2/3]: " midx
case "$midx" in
    1) set_one "$site_name" block ;;
    2) set_one "$site_name" observe ;;
    3) set_one "$site_name" off ;;
    *) echo "已取消" ;;
esac
