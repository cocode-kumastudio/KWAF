#!/bin/bash
# KWAF CLI 子脚本：查看核心服务、引擎、端口接管、站点模式与封禁统计
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

echo -e "${C_BOLD}========== KWAF 运行状态 ==========${C_RESET}"

if systemctl is-active --quiet "$KWAF_SVC"; then
    ok "系统服务：运行中（$KWAF_SVC active，PID $(systemctl show -p MainPID --value "$KWAF_SVC")）"
else
    err "系统服务：未运行（$KWAF_SVC $(systemctl is-active "$KWAF_SVC")）"
fi

kwaf_api GET /api/health
if [ "$API_CODE" = "200" ]; then
    echo "$API_BODY" | python3 -c '
import sys, json
d = json.load(sys.stdin)
ok = bool(d.get("engine_ok"))
up = int(d.get("uptime_sec") or 0)
print("%s 引擎与接口 : %s（kwafd v%s，CRS %s，运行时长 %d 小时 %d 分）" % ("\033[32m✔\033[0m" if ok else "\033[33m!\033[0m", "正常" if ok else "异常: " + str(d.get("engine_error","")), d.get("version",""), d.get("crs_version",""), up // 3600, (up % 3600) // 60))
print("封禁概况   : 当前 %s 个 IP 处于封禁中" % d.get("active_bans", 0))
'
else
    err "守护引擎：接口无响应（HTTP $API_CODE）"
fi

kwaf_api GET /api/rules
if [ "$API_CODE" = "200" ]; then
    echo "$API_BODY" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print("CRS 规则集 : %s（规则文件 %s 个）" % (d.get("crs_version") or d.get("crsVersion") or "未知", d.get("crs_files", d.get("crsFiles", "-"))))
vp = d.get("virtual_patches", d.get("virtualPatches", [])) or []
print("虚拟补丁   : 共 %s 条" % len(vp))
' 2>/dev/null || true
fi

kwaf_api GET /api/config
if [ "$API_CODE" = "200" ]; then
    echo "$API_BODY" | python3 -c '
import sys, json
d = json.load(sys.stdin)
sites = d.get("sites") or {}
print("可信代理   : %s" % ", ".join(d.get("trusted_proxies") or []))
print("自动封禁   : %s（%s 秒内命中 %s 次封禁 %s 秒）" % ("开启" if d.get("auto_ban_enabled") else "关闭", d.get("auto_ban_window_sec"), d.get("auto_ban_threshold"), d.get("auto_ban_sec")))
print("站点防护   :")
label = {"block": "拦截模式", "observe": "观察模式", "off": "已关闭"}
for name, s in sites.items():
    print("  - %-28s %s" % (name, label.get(s.get("mode"), s.get("mode"))))
' 2>/dev/null
fi

kwaf_api GET /api/conflicts/summary
if [ "$API_CODE" = "200" ]; then
    echo "$API_BODY" | python3 -c '
import sys, json
d = json.load(sys.stdin).get("summary") or {}
if d.get("btwaf_hooks_active"):
    print("冲突摘要   : \033[31m官方 WAF 钩子仍挂载（与 KWAF 冲突，运行 kwaf conflicts 处理）\033[0m")
elif d.get("btwaf_quarantined"):
    print("冲突摘要   : \033[36m官方 WAF 钩子已隔离备份（kwaf conflicts restore 可恢复）\033[0m")
elif d.get("btwaf_installed"):
    print("冲突摘要   : 官方 WAF 仅目录残留、钩子未挂载（不冲突）")
' 2>/dev/null || true
fi

ss -lnt 2>/dev/null | awk '$4 ~ /:(80|443)$/ {print "端口监听   : "$4" 已处于监听状态"}' | sort -u
echo -e "${C_BOLD}=================================${C_RESET}"
