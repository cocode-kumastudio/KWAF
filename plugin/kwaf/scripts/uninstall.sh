#!/bin/bash
# KWAF CLI 子脚本：终端一键卸载 KWAF（先恢复 Nginx 交还端口，再按选项恢复/保留官方 WAF 隔离备份，最后清理文件）
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

RESTORE_OPT="ask"
for arg in "$@"; do
    case "$arg" in
        --restore-conflicts) RESTORE_OPT="yes" ;;
        --no-restore-conflicts) RESTORE_OPT="no" ;;
        -h|--help)
            echo "用法: kwaf uninstall [--restore-conflicts | --no-restore-conflicts]"
            exit 0
            ;;
    esac
done

echo -e "${C_RED}${C_BOLD}==================== 卸载 KWAF 确认 ====================${C_RESET}"
echo " 卸载将执行："
echo "  1. 交还 80/443 端口并从备份恢复 KWAF 接管前的 Nginx 配置（失败则中止卸载）"
echo "  2. 默认恢复已隔离备份的宝塔官方 WAF Nginx 钩子（可选跳过，跳过会把备份转存到 /root）"
echo "  3. 停止并注销 kwafd 系统服务，移除宝塔左侧 KWAF 菜单"
echo "  4. 删除插件目录、/www/server/kwaf（含程序/规则/日志/冲突备份）、运行目录与 /usr/bin/kwaf"
echo " 宝塔面板本身、网站程序文件、数据库与 /www/server/btwaf 原数据均不受影响。"
echo -e "${C_RED}=======================================================${C_RESET}"

if [ "$RESTORE_OPT" = "ask" ]; then
    restore_yes="Y"
    if [ -t 0 ]; then
        read -r -p "卸载时是否恢复已隔离的宝塔官方 WAF 钩子？[Y/n]（直接回车默认 Y）: " ans || ans="Y"
        case "$ans" in
            n|N|no|NO) restore_yes="n" ;;
            *) restore_yes="Y" ;;
        esac
    else
        restore_yes="${KWAF_RESTORE_CONFLICTS:-Y}"
    fi
    case "$restore_yes" in
        n|N|0|false|no) FLAG="--no-restore-conflicts" ;;
        *) FLAG="--restore-conflicts" ;;
    esac
else
    if [ "$RESTORE_OPT" = "yes" ]; then FLAG="--restore-conflicts"; else FLAG="--no-restore-conflicts"; fi
fi

echo
read -r -p "请输入「确认卸载」四个字继续（其他输入取消）: " confirm
if [ "$confirm" != "确认卸载" ]; then
    echo "口令不匹配，已取消卸载。"
    exit 0
fi

PLUGIN_UNINSTALL="/www/server/panel/plugin/kwaf/uninstall.sh"
if [ -f "$PLUGIN_UNINSTALL" ]; then
    info "执行卸载预检（交还端口 / 处理官方 WAF 隔离备份）..."
    if bash "$PLUGIN_UNINSTALL" "$FLAG"; then
        rm -f /usr/bin/kwaf 2>/dev/null || true
        ok "卸载预检与配置恢复已完成，后台约 5–10 秒清理全部 KWAF 文件"
        exit 0
    else
        err "卸载预检未通过，已中止卸载，未删除 KWAF 或备份文件。"
        exit 1
    fi
fi

# 兜底：插件目录已不存在时直接在本进程完成卸载（同样先恢复、失败不删文件）
warn "未找到插件目录内的 uninstall.sh，使用内置流程直接卸载..."
export KWAF_RESTORE_FLAG="$FLAG"
python3 - <<'PY' || { err "恢复端口或处理官方 WAF 备份失败，已中止卸载。"; exit 1; }
import glob, http.client, json, os, shutil, socket, subprocess, sys, time

SOCK = "/run/kwaf/kwafd.sock"
KWAF_HOME = "/www/server/kwaf"
RESTORE = os.environ.get("KWAF_RESTORE_FLAG") == "--restore-conflicts"

def api(path, payload):
    class U(http.client.HTTPConnection):
        def __init__(self, p):
            super().__init__("localhost", timeout=90)
            self.p = p
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.connect(self.p)
    u = U(SOCK)
    u.request("POST", path, body=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    return json.loads(u.getresponse().read().decode("utf-8", "replace"))

def cli(flag, confirm, extra):
    cmd = [KWAF_HOME + "/kwafd", flag]
    if confirm: cmd += ["--confirm", confirm]
    cmd += extra
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    for line in reversed((p.stdout or "").strip().splitlines()):
        if line.strip().startswith("{"):
            return json.loads(line)
    return {"ok": False, "error": p.stderr or p.stdout}

if os.path.exists(SOCK):
    d = api("/api/protection/disable_all", {"clear_bans": True})
    if not d.get("ok") or not d.get("proxy_stopped"):
        print("disable_all 失败:", d.get("error")); sys.exit(1)
    r = api("/api/conflicts/restore", {"confirm": "确认恢复", "reason": "uninstall"}) if RESTORE else {"ok": True}
else:
    r = cli("--conflict-restore", "确认恢复", ["--reason", "uninstall"]) if RESTORE else {"ok": True}
if not r.get("ok"):
    print("恢复官方 WAF 失败:", r.get("error"))
    for s in glob.glob(KWAF_HOME + "/backups/conflicts/*/manual_restore.sh"):
        print("可尝试独立恢复脚本:", s)
    sys.exit(2)
if not RESTORE and os.path.isfile(KWAF_HOME + "/backups/conflicts/active.json"):
    dst = "/root/kwaf_conflict_backups_" + time.strftime("%Y%m%d_%H%M%S")
    shutil.copytree(KWAF_HOME + "/backups/conflicts", dst)
    print("官方 WAF 隔离备份已转存到:", dst)
PY

systemctl disable --now kwaf-watchdog.timer >/dev/null 2>&1 || true
systemctl stop kwaf-watchdog.timer kwaf-watchdog.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/kwaf-watchdog.service /etc/systemd/system/kwaf-watchdog.timer /etc/cron.d/kwaf-watchdog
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
