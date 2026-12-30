#!/usr/bin/env bash
# KWAF 外部看门狗：监控 kwafd 进程状态、健康接口与 80/443 端口可达性。
# 当 kwafd 崩溃、OOM 被系统杀死、卡死或端口失联时，秒级停止异常进程并把 80/443 交还 Nginx，
# 随后以 manual_bypass（Nginx 直连）模式重新拉起 kwafd 供面板管理，绝不与直连模式抢端口。
set -u
KWAF_HOME="/www/server/kwaf"
[ -d "$KWAF_HOME" ] || exit 0
[ -x "$KWAF_HOME/kwafd" ] || exit 0

LOCK="/run/kwaf-watchdog.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK"
    flock -n 9 || exit 0
fi

python3 - <<'PY'
import json, os, socket, subprocess, sys, time

HOME = "/www/server/kwaf"
CFG_PATH = HOME + "/config.json"
STATE_DIR = HOME + "/data"
LOG_PATH = STATE_DIR + "/watchdog.log"
STATUS_PATH = STATE_DIR + "/watchdog_status.json"
COUNT_PATH = "/run/kwaf_watchdog_fail_count"
RESTART_MARK = "/run/kwaf_manual_restart"
SOCK_PATH = "/run/kwaf/kwafd.sock"

os.makedirs(STATE_DIR, exist_ok=True)

def log_wd(msg):
    line = "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line)
    if os.path.getsize(LOG_PATH) > 512 * 1024:
        with open(LOG_PATH, "rb") as f:
            tail = f.read()[-256 * 1024:]
        with open(LOG_PATH, "wb") as f:
            f.write(tail)

def write_status(obj):
    obj["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    tmp = STATUS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, STATUS_PATH)

def get_fail_count():
    try:
        return int(open(COUNT_PATH).read().strip() or "0")
    except Exception:
        return 0

def set_fail_count(n):
    try:
        with open(COUNT_PATH, "w") as f:
            f.write(str(n))
    except Exception:
        pass

def tcp_open(port, timeout=1.5):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False

def uds_health(timeout=2.0):
    if not os.path.exists(SOCK_PATH):
        return False
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(SOCK_PATH)
        s.sendall(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        buf = b""
        while len(buf) < 8192:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
            if b"\r\n\r\n" in buf and len(buf.split(b"\r\n\r\n", 1)[1]) > 10:
                break
        s.close()
        head = buf.split(b"\r\n", 1)[0]
        return b" 200" in head
    except Exception:
        return False

def systemctl_state():
    try:
        p = subprocess.run(["systemctl", "show", "kwafd.service", "-p", "ActiveState", "-p", "SubState", "-p", "MainPID"],
                           capture_output=True, text=True, timeout=3)
        kv = {}
        for line in p.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k] = v
        if kv:
            return kv.get("ActiveState", ""), kv.get("SubState", ""), int(kv.get("MainPID") or "0")
    except Exception:
        pass
    return "", "", 0

def proc_age_sec(pid):
    if pid <= 0:
        return -1
    try:
        up = float(open("/proc/uptime").read().split()[0])
        stat = open("/proc/%d/stat" % pid).read()
        rest = stat[stat.rfind(")") + 2:].split()
        ticks = float(rest[19])
        clk = os.sysconf("SC_CLK_TCK")
        return up - ticks / clk
    except Exception:
        return -1

# 0. 菜单自愈巡检（节流每 180 秒最多一次；异常只记日志，绝不影响端口守护与自动旁路主流程）
MENU_STAMP = "/run/kwaf_menu_guard_last"
try:
    due = True
    if os.path.exists(MENU_STAMP) and time.time() - os.path.getmtime(MENU_STAMP) < 180:
        due = False
    if due:
        with open(MENU_STAMP, "w") as mf:
            mf.write(str(int(time.time())))
        menu_script = HOME + "/kwaf_menu.py"
        if os.path.isfile(HOME + "/menu_enabled.flag") and os.path.isfile(menu_script):
            mr = subprocess.run(["python3", menu_script, "ensure"], capture_output=True, text=True, timeout=110)
            try:
                mres = json.loads((mr.stdout or "").strip().splitlines()[-1])
            except Exception:
                mres = {}
            if mres.get("healed"):
                log_wd("MENU-HEAL 检测到宝塔菜单/路由注入被覆盖（常见于面板升级），已自动重注入，complete=%s" % mres.get("complete"))
            elif mr.returncode != 0:
                log_wd("WARN 菜单自愈检查异常退出: %s" % (mr.stderr or mr.stdout).strip()[:200])
except Exception as e:
    log_wd("WARN 菜单自愈巡检异常（不影响端口守护）: %s" % str(e)[:200])

# 1. 读取配置：关闭接管或手动/自动直连模式下绝不抢端口
try:
    cfg = json.load(open(CFG_PATH, encoding="utf-8"))
except Exception:
    write_status({"healthy": True, "skipped": True, "detail": "config.json 尚未生成"})
    sys.exit(0)

proxy_enabled = bool(cfg.get("proxy_enabled"))
manual_bypass = bool(cfg.get("manual_bypass"))
if not proxy_enabled or manual_bypass:
    set_fail_count(0)
    write_status({"healthy": True, "mode": "direct_nginx", "proxy_enabled": False,
                  "detail": "网站处于 Nginx 直连/未接管模式，看门狗不干预"})
    sys.exit(0)

# 2. 手动重启宽限期标记（restart.sh 写入，避免正常重启被误判）
if os.path.exists(RESTART_MARK):
    try:
        if time.time() - os.path.getmtime(RESTART_MARK) < 45:
            write_status({"healthy": True, "skipped": True, "detail": "手动重启保护窗口内"})
            sys.exit(0)
    except Exception:
        pass

# 3. 检查端口与健康接口
http_listen = str(cfg.get("http_listen") or ":80")
port_str = http_listen.rsplit(":", 1)[-1]
try:
    port = int(port_str)
except Exception:
    port = 80

active_state, sub_state, main_pid = systemctl_state()
if active_state == "activating" and sub_state == "start":
    # 启动中仍检查宽限期；若超时未完成启动则继续按失败累计
    pass

age = proc_age_sec(main_pid)
if age >= 0 and age < 20:
    set_fail_count(0)
    write_status({"healthy": True, "skipped": True, "detail": "进程启动不足 20 秒宽限期（age=%.1fs）" % age})
    sys.exit(0)

port_ok = tcp_open(port)
health_ok = uds_health() if port_ok else False
svc_failed = (active_state == "failed")

if port_ok and health_ok and active_state in ("", "active"):
    set_fail_count(0)
    write_status({"healthy": True, "mode": "waf_active", "detail": "kwafd 与 80/443 监听健康"})
    sys.exit(0)

cnt = get_fail_count() + 1
set_fail_count(cnt)
threshold = 1 if svc_failed else 2
reason = "kwafd 状态=%s/%s, 80/443端口可达=%s, 健康接口正常=%s" % (active_state, sub_state, port_ok, health_ok)

if cnt < threshold:
    log_wd("WARN 检测到异常（第 %d/%d 次）：%s，继续观察" % (cnt, threshold, reason))
    write_status({"healthy": False, "failing_count": cnt, "threshold": threshold, "detail": "观察中：" + reason})
    sys.exit(0)

# 4. 确认故障：执行安全旁路恢复，杜绝端口抖动
log_wd("CRITICAL 触发自动应急旁路（已连续失败 %d 次）：%s。正在交还 80/443 给 Nginx..." % (cnt, reason))
try:
    subprocess.run(["systemctl", "stop", "kwafd.service"], capture_output=True, timeout=12)
except Exception as e:
    log_wd("WARN systemctl stop kwafd 异常: %s" % e)

# 兜底强杀仍占用端口的残留进程
try:
    pids = os.listdir("/proc")
    for p in pids:
        if not p.isdigit():
            continue
        try:
            if open("/proc/%s/comm" % p).read().strip() == "kwafd":
                os.kill(int(p), 9)
        except Exception:
            pass
except Exception:
    pass

r = subprocess.run([HOME + "/kwafd", "--emergency-restore"], capture_output=True, text=True, timeout=30)
log_wd("EMERGENCY-RESTORE 输出: %s %s" % (r.stdout.strip()[:500], r.stderr.strip()[:300]))

# 以直连（manual_bypass）模式拉起 kwafd 供面板访问（配置已由 --emergency-restore 落盘）
try:
    subprocess.run(["systemctl", "start", "kwafd.service"], capture_output=True, timeout=20)
except Exception as e:
    log_wd("WARN 重新拉起 kwafd 异常: %s" % e)

ok80 = False
for _ in range(10):
    if tcp_open(80, 1.0):
        ok80 = True
        break
    time.sleep(0.5)

set_fail_count(0)
log_wd("RESULT 自动旁路完成，网站当前由 Nginx 直接监听 80/443（80端口可达=%s）" % ok80)
write_status({
    "healthy": False, "auto_bypass": True, "bypass_ok": bool(r.returncode == 0 and ok80),
    "detail": "看门狗检测到核心异常已自动切换 Nginx 直连保护网站，请点击「恢复 KWAF 防护」重新接入",
    "last_reason": reason,
})
sys.exit(0)
PY
