#!/bin/bash
# KWAF CLI 子脚本：查看实时攻击日志（Ctrl+C 退出跟踪）
# 用法：
#   kwaf logs            先看最近 20 条，再实时滚动跟踪
#   kwaf logs -n 100     先看最近 100 条，再实时跟踪
#   kwaf logs --no-follow 只看历史最近 50 条后退出
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
need_root

LOG_FILE="$KWAF_HOME/logs/events.jsonl"
N=20
FOLLOW=1
while [ $# -gt 0 ]; do
    case "$1" in
        -n|--lines) N="${2:-20}"; shift 2 ;;
        --no-follow|-f0) FOLLOW=0; shift ;;
        *) N="$1"; shift ;;
    esac
done

if [ ! -f "$LOG_FILE" ]; then
    warn "日志文件不存在：$LOG_FILE"
    exit 1
fi

FMT_PY='
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        e = json.loads(line)
    except Exception:
        continue
    ts = str(e.get("time", ""))[5:19]
    ip = e.get("ip", "-")
    act = str(e.get("action", "-")).upper()
    cat = e.get("category", "-")
    uri = (e.get("uri") or "/")[:90]
    rid = e.get("rule_id", "")
    msg = (e.get("msg") or e.get("message") or "")[:45]
    print("\033[90m%s\033[0m  \033[36m%-15s\033[0m  \033[31m%-8s\033[0m  %-8s  %-16s %-90s %s %s" % (ts, ip, act, cat, str(rid), uri, e.get("host",""), msg), flush=True)
'

info "显示最近 $N 条安全日志${C_CYAN}（如处于跟踪模式，按 Ctrl+C 退出）..."
if [ "$FOLLOW" = "1" ]; then
    tail -n "$N" -F "$LOG_FILE" 2>/dev/null | python3 -u -c "$FMT_PY"
else
    tail -n "$N" "$LOG_FILE" | python3 -u -c "$FMT_PY"
fi
