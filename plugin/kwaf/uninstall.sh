#!/bin/bash
# KWAF 卸载脚本：先恢复 Nginx 原配置并交还 80/443 端口，再按选项恢复/备份官方 WAF 隔离钩子，最后清理服务与文件
# 参数：
#   --restore-conflicts     卸载时恢复已隔离的官方 WAF（默认）
#   --no-restore-conflicts  不自动恢复，但会把未恢复的隔离备份转存到 /root/kwaf_conflict_backups_<时间戳> 保留
set -u

RESTORE_CONFLICTS="${KWAF_RESTORE_CONFLICTS:-1}"
case "$RESTORE_CONFLICTS" in
    true|yes|on) RESTORE_CONFLICTS=1 ;;
    false|no|off|0) RESTORE_CONFLICTS=0 ;;
esac
for arg in "$@"; do
    case "$arg" in
        --restore-conflicts) RESTORE_CONFLICTS=1 ;;
        --no-restore-conflicts) RESTORE_CONFLICTS=0 ;;
    esac
done

echo "==> 卸载预检：交还 80/443 端口并处理官方 WAF 隔离备份（restore_conflicts=$RESTORE_CONFLICTS）..."
if ! RESTORE_CONFLICTS="$RESTORE_CONFLICTS" python3 - <<'PY'
import glob, http.client, json, os, shutil, socket, subprocess, sys, time

RESTORE = os.environ.get("RESTORE_CONFLICTS", "1") == "1"
SOCK = "/run/kwaf/kwafd.sock"
KWAF_HOME = "/www/server/kwaf"
CONFLICT_DIR = os.path.join(KWAF_HOME, "backups/conflicts")
KWAF_BIN = os.path.join(KWAF_HOME, "kwafd")

class U(http.client.HTTPConnection):
    def __init__(self, p, timeout=90):
        super().__init__("localhost", timeout=timeout)
        self.p = p
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(90)
        self.sock.connect(self.p)

def api(path, payload, timeout=90):
    u = U(SOCK, timeout)
    body = json.dumps(payload).encode("utf-8")
    u.request("POST", path, body=body, headers={"Content-Type": "application/json"})
    r = u.getresponse()
    raw = r.read().decode("utf-8", "replace")
    try:
        return json.loads(raw)
    except Exception:
        return {"ok": False, "error": "HTTP %s: %s" % (r.status, raw[:200])}

def cli(flag, confirm, extra=None):
    if not os.path.isfile(KWAF_BIN):
        return {"ok": False, "error": "离线工具不存在: " + KWAF_BIN}
    cmd = [KWAF_BIN, flag]
    if confirm:
        cmd += ["--confirm", confirm]
    if extra:
        cmd += extra
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        for line in reversed((p.stdout or "").strip().splitlines()):
            line = line.strip()
            if line.startswith("{"):
                return json.loads(line)
        return {"ok": False, "error": (p.stderr or p.stdout or "")[-300:]}
    except Exception as e:
        return {"ok": False, "error": str(e)}

# 1. 交还端口并恢复 Nginx 原配置（套接字存在时执行；失败则中止卸载）
if os.path.exists(SOCK):
    try:
        d = api("/api/protection/disable_all", {"clear_bans": True}, 60)
    except Exception as e:
        print("disable_all 请求异常: %s" % e)
        sys.exit(1)
    if not d.get("ok") or not d.get("proxy_stopped"):
        print("交还 80/443 或恢复 Nginx 配置失败，已中止卸载: %s" % (d.get("error") or d.get("msg") or d))
        sys.exit(1)
    print("  [OK] KWAF 已交还端口并恢复 Nginx 配置")
else:
    print("  [INFO] 管理套接字不存在（kwafd 未运行），跳过在线交还步骤")

# 2. 处理官方 WAF 隔离备份
if RESTORE:
    r = None
    if os.path.exists(SOCK):
        try:
            r = api("/api/conflicts/restore", {"confirm": "确认恢复", "reason": "uninstall"}, 120)
        except Exception as e:
            r = {"ok": False, "error": "套接字调用异常: %s" % e}
    if r is None or (not r.get("ok") and ("未运行" in str(r.get("error", "")) or "套接字" in str(r.get("error", "")))):
        r = cli("--conflict-restore", "确认恢复", ["--reason", "uninstall"])
    if not r.get("ok"):
        print("\n[中止卸载] 官方 WAF 隔离钩子恢复未完成：%s" % r.get("error", "未知错误"))
        scripts = sorted(glob.glob(os.path.join(CONFLICT_DIR, "*", "manual_restore.sh")))
        if scripts:
            print("备份完好保留。可先执行以下独立恢复脚本后重试卸载：")
            for s in scripts:
                print("  bash %s" % s)
        else:
            print("KWAF 文件与备份未删除，可排查后重试卸载。")
        sys.exit(2)
    print("  [OK] %s" % (r.get("msg") or "官方 WAF 配置已恢复/核对"))
else:
    if os.path.isfile(os.path.join(CONFLICT_DIR, "active.json")):
        dst = "/root/kwaf_conflict_backups_" + time.strftime("%Y%m%d_%H%M%S")
        try:
            shutil.copytree(CONFLICT_DIR, dst)
            with open(os.path.join(dst, "请先读我.txt"), "w", encoding="utf-8") as f:
                f.write("卸载 KWAF 时选择了不自动恢复官方 WAF。\n")
                f.write("本目录已完整保留隔离清单与备份，事后如需恢复可执行任一子目录下的 manual_restore.sh。\n")
            print("  [OK] 已按选择跳过恢复，隔离备份完整转存至: %s" % dst)
        except Exception as e:
            print("备份转存到 /root 失败，已中止卸载以防误删恢复备份: %s" % e)
            sys.exit(3)
    else:
        print("  [INFO] 当前没有处于隔离状态的官方 WAF 备份，无需转存")
PY
then
    echo "卸载预检未通过，已停止卸载；服务与备份文件均未被删除。" >&2
    exit 1
fi

# 3. 预检与恢复全部通过后再安排后台清理
SCRIPT_TMP="/tmp/kwaf_uninstall_safe_$$.sh"
cat > "$SCRIPT_TMP" <<'EOF'
#!/bin/bash
sleep 2
systemctl disable --now kwaf-watchdog.timer >/dev/null 2>&1 || true
systemctl stop kwaf-watchdog.timer kwaf-watchdog.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/kwaf-watchdog.service /etc/systemd/system/kwaf-watchdog.timer /etc/cron.d/kwaf-watchdog
systemctl stop kwafd.service 2>/dev/null || true
systemctl disable kwafd.service 2>/dev/null || true
if [ -f /www/server/kwaf/kwaf_menu.py ]; then
    python3 /www/server/kwaf/kwaf_menu.py restore || true
fi
rm -f /etc/systemd/system/kwafd.service
systemctl daemon-reload 2>/dev/null || true
rm -rf /www/server/panel/plugin/kwaf
rm -rf /www/server/kwaf
rm -rf /run/kwaf
rm -f /www/server/panel/vhost/nginx/00-kwaf-realip.conf
rm -f /usr/bin/kwaf
NGINX_BIN="/www/server/nginx/sbin/nginx"
if [ -x "$NGINX_BIN" ] && "$NGINX_BIN" -t 2>/dev/null; then
    "$NGINX_BIN" -s reload 2>/dev/null || true
fi
rm -f "$0"
EOF

chmod 700 "$SCRIPT_TMP"
nohup bash "$SCRIPT_TMP" >/tmp/kwaf_uninstall.log 2>&1 &
echo "KWAF uninstall started: Nginx restore and conflict handling finished, background cleanup running"
