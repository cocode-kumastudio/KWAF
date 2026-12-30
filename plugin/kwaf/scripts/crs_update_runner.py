#!/usr/bin/env python3
"""KWAF CRS 在线更新后台执行器（由面板插件以后台进程拉起，也可独立执行）。

用法：
    python3 crs_update_runner.py <crs_update.sh 路径> [目标版本号，留空/auto 表示最新正式版]

职责：
- 通过 flock 单实例锁防止面板与 CLI 并发更新同一套 CRS 目录；
- 执行 crs_update.sh 并将完整输出写入 crs_update.log；
- 实时/结束后原子写入 crs_update_status.json 供面板轮询进度与结果。
"""
import fcntl
import json
import os
import subprocess
import sys
import time

STATUS_PATH = os.environ.get("KWAF_CRS_STATUS_PATH", "/www/server/kwaf/data/crs_update_status.json")
LOG_PATH = os.environ.get("KWAF_CRS_LOG_PATH", "/www/server/kwaf/data/crs_update.log")
LOCK_PATH = os.environ.get("KWAF_CRS_LOCK_PATH", "/run/kwaf_crs_update.lock")


def write_status(obj):
    os.makedirs(os.path.dirname(STATUS_PATH), exist_ok=True)
    obj["updated_at"] = time.time()
    tmp = STATUS_PATH + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, STATUS_PATH)


def main():
    if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
        print("crs_update.sh not found", file=sys.stderr)
        return 2
    script_path = sys.argv[1]
    version_arg = sys.argv[2] if len(sys.argv) > 2 else "auto"
    if version_arg in ("", "latest"):
        version_arg = "auto"
    target_label = "latest" if version_arg == "auto" else version_arg

    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    lock_f = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        write_status({"running": False, "ok": False, "target": target_label, "message": "已有 CRS 更新任务正在执行，本次请求未重复启动"})
        return 3

    started = time.time()
    with open(LOG_PATH, "w", encoding="utf-8") as logf:
        logf.write("=== KWAF CRS update start, target=%s ===\n" % target_label)
        logf.flush()
        write_status({"running": True, "pid": os.getpid(), "target": target_label, "started_at": started, "log_tail": "正在启动 CRS 更新任务..."})
        try:
            p = subprocess.run(["bash", script_path, version_arg], stdout=logf, stderr=subprocess.STDOUT, timeout=600, check=False)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            logf.write("\n[TIMEOUT] CRS 更新超过 600 秒未完成\n")
            rc = 124
        except Exception as e:
            logf.write("\n[ERROR] CRS 更新执行异常: %s\n" % str(e))
            rc = 1
        logf.write("\n=== KWAF CRS update finished, rc=%d ===\n" % rc)

    try:
        with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
            tail = f.read()[-4000:]
    except Exception:
        tail = ""

    ok = rc == 0
    write_status({
        "running": False,
        "ok": ok,
        "exit_code": rc,
        "target": target_label,
        "started_at": started,
        "finished_at": time.time(),
        "message": ("CRS 规则库更新并热加载成功（目标 %s）" % target_label) if ok else ("CRS 更新未成功（退出码 %d），已保留或回滚原规则库，详见日志尾部" % rc),
        "log_tail": tail,
    })
    return rc


if __name__ == "__main__":
    sys.exit(main())
