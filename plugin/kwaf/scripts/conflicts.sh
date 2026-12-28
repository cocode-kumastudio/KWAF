#!/bin/bash
# KWAF CLI 子脚本：冲突检测与官方 WAF（btwaf）实验性隔离/恢复
# 用法：
#   kwaf conflicts [scan] [--deep]        扫描端口/WAF/钩子/指令/定时任务等冲突（--deep 加跑 nginx -t 与端口占用）
#   kwaf conflicts quarantine [--include-total]   手动确认后隔离并备份官方 WAF 的 Nginx 钩子（实验性）
#   kwaf conflicts restore                手动确认后恢复已隔离的官方 WAF Nginx 配置
#   kwaf conflicts manual                 打印手动关闭官方 WAF 钩子的命令教程
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

SUB="${1:-scan}"
[ $# -gt 0 ] && shift || true

DEEP=0
INCLUDE_TOTAL=0
CONFIRM_ARG=""
case "$SUB" in
    --deep) DEEP=1; SUB="scan" ;;
    -h|--help|help)
        sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
esac
while [ $# -gt 0 ]; do
    case "$1" in
        --deep) DEEP=1 ;;
        --include-total) INCLUDE_TOTAL=1 ;;
        --confirm) CONFIRM_ARG="${2:-}"; shift ;;
        *) warn "忽略未识别参数: $1" ;;
    esac
    shift
done

KWAF_BIN="$KWAF_HOME/kwafd"
[ -x "$KWAF_BIN" ] || KWAF_BIN="kwafd"

case "$SUB" in
    scan)
        if [ "$DEEP" = "1" ]; then
            info "正在执行深度冲突扫描（含 nginx -t、端口占用、Docker 端口映射、SELinux、钩子与指令检查）..."
            BODY='{"deep":true}'
            kwaf_api POST /api/conflicts/scan "$BODY"
            if [ "$API_CODE" != "200" ]; then
                RAW="$("$KWAF_BIN" --conflict-scan --deep 2>/dev/null || true)"
            else
                RAW="$API_BODY"
            fi
        else
            info "正在执行快速冲突扫描（加 --deep 可检查端口占用与 nginx -t）..."
            kwaf_api GET /api/conflicts/scan
            if [ "$API_CODE" != "200" ]; then
                RAW="$("$KWAF_BIN" --conflict-scan 2>/dev/null || true)"
            else
                RAW="$API_BODY"
            fi
        fi
        if [ -z "$RAW" ]; then
            err "无法获取冲突扫描结果（请确认 /www/server/kwaf/kwafd 存在）"
            exit 1
        fi
        echo "$RAW" | python3 -c '
import sys, json
try:
    d = json.loads(sys.stdin.read())
except Exception as e:
    print("解析扫描结果失败:", e); sys.exit(1)
if not d.get("ok") and not d.get("items"):
    print("扫描失败:", d.get("error", "未知错误")); sys.exit(1)
b = d.get("btwaf") or {}
print("")
print("==================== 官方 WAF（btwaf）状态 ====================")
st = "未安装" if not b.get("installed") else ("钩子挂载中（会与 KWAF 冲突）" if b.get("hooks_active") else ("已隔离备份" if b.get("quarantined") else "目录存在但钩子未挂载（不冲突）"))
print("  当前状态     : %s" % st)
co = b.get("config_open")
print("  config.open  : %s" % ("未读取到" if co is None else ("true（开启）" if co else "false（关闭）")))
print("  活动钩子语句 : %s 处" % b.get("active_hook_count", 0))
if d.get("quarantine"):
    print("  隔离备份编号 : %s" % d["quarantine"].get("id"))
print("==================== 检测结果统计 ====================")
print("  阻断项(blocker) : %d    警告项(warning) : %d    提示项(info) : %d" % (d.get("blocker_count",0), d.get("warning_count",0), d.get("info_count",0)))
for it in d.get("items") or []:
    sev = it.get("severity")
    tag = {"blocker": "\033[31m[阻断]\033[0m", "warning": "\033[33m[告警]\033[0m", "info": "\033[36m[提示]\033[0m"}.get(sev, "[信息]")
    print("")
    print("%s %s" % (tag, it.get("name")))
    print("      %s" % (it.get("summary") or ""))
    if it.get("detail"):
        print("      说明: %s" % it.get("detail"))
    for ev in (it.get("evidence") or [])[:4]:
        print("      证据: %s" % ev)
    ma = (it.get("manual_action") or "").strip()
    if ma and sev in ("blocker", "warning"):
        print("      处理参考:")
        for ln in ma.splitlines()[:12]:
            print("        %s" % ln)
if d.get("passed"):
    print("")
    print("\033[32m[通过]\033[0m 共 %d 项检查未发现问题（如：%s）" % (len(d["passed"]), "、".join(d["passed"][:6])))
print("")
print("提示：隔离与恢复均需手动确认 -> kwaf conflicts quarantine / kwaf conflicts restore")
' || { err "输出格式化异常，原始返回："; echo "$RAW" | head -c 800; exit 1; }
        ;;

    status)
        RAW="$("$KWAF_BIN" --conflict-status 2>/dev/null || true)"
        echo "${RAW:-{\"ok\":false,\"error\":\"离线状态读取失败\"}}" | python3 -m json.tool 2>/dev/null || echo "$RAW"
        ;;

    manual)
        echo -e "${C_BOLD}手动关闭宝塔官方 WAF（btwaf）Nginx 钩子参考步骤：${C_RESET}"
        echo ""
        echo '# 1. 先备份（放在 /root，避免 /tmp 重启丢失）'
        echo 'BK="/root/btwaf_manual_backup_$(date +%Y%m%d_%H%M%S)"; mkdir -p "$BK"'
        echo 'cp -a /www/server/nginx/conf/nginx.conf "$BK/"'
        echo 'cp -a /www/server/panel/vhost/nginx/btwaf.conf "$BK/" 2>/dev/null || true'
        echo ''
        echo '# 2. 移出被 *.conf 自动加载的钩子文件（不删除 /www/server/btwaf 数据目录）'
        echo 'mv /www/server/panel/vhost/nginx/btwaf.conf "$BK/"'
        echo ''
        echo '# 3. 检查其他配置文件中是否仍挂载了 btwaf（若有输出，手动编辑注释对应行）'
        echo "grep -RInE '^[^#]*btwaf' /www/server/nginx/conf/nginx.conf /www/server/panel/vhost/nginx/*.conf 2>/dev/null || true"
        echo ''
        echo '# 4. 校验并平滑重载'
        echo '/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload'
        echo ""
        info "说明：官方 WAF 在面板里「关闭开关」只会把 config.json 的 open 改为 false，Nginx 的 Lua 钩子与共享字典仍然加载；需要彻底摘掉钩子才不再占用请求链。"
        ;;

    quarantine)
        echo -e "${C_YELLOW}${C_BOLD}========== 实验性功能：隔离并备份官方 WAF（btwaf） ==========${C_RESET}"
        echo " 本操作会："
        echo "  1. 备份后把纯 btwaf 钩子配置文件移入 /www/server/kwaf/backups/conflicts/<备份编号>/"
        echo "  2. 对混在其他文件里的 btwaf / lua 语句只注释对应语句，保留业务 server_name / listen"
        echo "  3. 若主配置显式 include 了 btwaf 文件，则注释该 include 行（保留目标原文件不动）"
        echo "  4. 自动执行 nginx -t 与平滑 reload，任何一步失败都会自动回滚到操作前状态"
        echo " 不会删除：/www/server/btwaf 数据目录、宝塔插件目录、crontab 或 systemd 服务。"
        echo " 独立恢复脚本 manual_restore.sh 会生成在备份目录内，KWAF 卸载后也可离线恢复。"
        [ "$INCLUDE_TOTAL" = "1" ] && echo " 已勾选 --include-total：同时处理 total 日志统计钩子。"
        echo -e "${C_YELLOW}=========================================================${C_RESET}"
        if [ -n "$CONFIRM_ARG" ]; then
            confirm="$CONFIRM_ARG"
        else
            read -r -p "确认执行请输入「确认隔离」四个字（其他输入取消）: " confirm || true
        fi
        if [ "$confirm" != "确认隔离" ]; then
            echo "口令不匹配，已取消隔离，未修改任何文件。"
            exit 0
        fi
        BODY="$(python3 -c 'import json,sys; print(json.dumps({"target":"btwaf","confirm":"确认隔离","include_total":sys.argv[1]=="1"}))' "$INCLUDE_TOTAL")"
        if [ -n "$CONFIRM_ARG" ]; then CONFIRM_ARG="确认隔离"; fi
        kwaf_api POST /api/conflicts/quarantine "$BODY"
        if [ "$API_CODE" = "200" ] || { [ "$API_CODE" != "0" ] && [ -n "$API_BODY" ] && echo "$API_BODY" | grep -q '"ok"'; }; then
            RAW="$API_BODY"
        else
            EXTRA=""
            [ "$INCLUDE_TOTAL" = "1" ] && EXTRA="--include-total"
            RAW="$("$KWAF_BIN" --conflict-quarantine --confirm "确认隔离" $EXTRA 2>/dev/null || true)"
        fi
        echo "$RAW" | python3 -c '
import sys, json
d = {}
for _ln in reversed((sys.stdin.read() or '').splitlines()):
    _ln = _ln.strip()
    if _ln.startswith('{') and _ln.endswith('}'):
        d = json.loads(_ln); break
if d.get("ok"):
    print("\033[32m✔\033[0m " + (d.get("msg") or "隔离完成"))
    if d.get("backup_dir"): print("  备份目录   : %s" % d["backup_dir"])
    if d.get("manual_restore"): print("  独立恢复   : bash %s" % d["manual_restore"])
    for w in d.get("warnings") or []: print("  提示       : %s" % w)
    sys.exit(0)
print("\033[31m✘ 隔离未成功\033[0m " + (d.get("error") or "未知错误"))
sys.exit(1)
' || exit 1
        ;;

    restore)
        echo -e "${C_BOLD}========== 恢复已隔离的官方 WAF（btwaf）Nginx 钩子 ==========${C_RESET}"
        echo " 将按隔离清单精确还原移出的钩子文件与注释行（不会覆盖隔离后新生成的同名文件）。"
        if [ -n "$CONFIRM_ARG" ]; then
            confirm="$CONFIRM_ARG"
        else
            read -r -p "确认恢复请输入「确认恢复」四个字（其他输入取消）: " confirm || true
        fi
        if [ "$confirm" != "确认恢复" ]; then
            echo "口令不匹配，已取消恢复，未修改任何文件。"
            exit 0
        fi
        BODY="$(python3 -c 'import json; print(json.dumps({"confirm":"确认恢复","reason":"cli"}))')"
        kwaf_api POST /api/conflicts/restore "$BODY"
        if [ "$API_CODE" = "200" ] || { [ "$API_CODE" != "0" ] && [ -n "$API_BODY" ] && echo "$API_BODY" | grep -q '"ok"'; }; then
            RAW="$API_BODY"
        else
            RAW="$("$KWAF_BIN" --conflict-restore --confirm "确认恢复" --reason cli 2>/dev/null || true)"
        fi
        echo "$RAW" | python3 -c '
import sys, json
d = {}
for _ln in reversed((sys.stdin.read() or '').splitlines()):
    _ln = _ln.strip()
    if _ln.startswith('{') and _ln.endswith('}'):
        d = json.loads(_ln); break
if d.get("ok"):
    print("\033[32m✔\033[0m " + (d.get("msg") or "恢复完成"))
    for w in d.get("warnings") or []: print("  提示 : %s" % w)
    sys.exit(0)
print("\033[31m✘ 恢复未完成\033[0m " + (d.get("error") or "未知错误"))
if d.get("manual_restore"):
    print("  独立离线恢复脚本: bash %s" % d["manual_restore"])
sys.exit(1)
' || exit 1
        ;;

    *)
        err "未知子命令：$SUB（支持 scan / status / quarantine / restore / manual）"
        exit 1
        ;;
esac
