#!/usr/bin/env python3
"""KWAF 核心与插件在线一键升级后台执行器（由宝塔插件后台拉起，也可独立执行）。

用法：
    python3 self_update_runner.py <版本标签，如 v27.1.3> [install.sh 预期 sha256（可选）]

职责：
- flock 单实例锁防止并发升级；
- 下载指定 Release 的官方 install.sh 与 install.sh.sha256，执行前强制 sha256 校验；
- 以 `bash install.sh --version <tag>` 升级（默认保留 CRS、配置文件与全部站点防护模式）；
- 原子写入 self_update_status.json 与 self_update.log 供面板轮询进度、日志尾部和结果。
"""
import contextlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

try:
    import fcntl
except ImportError:  # 非 POSIX 平台仅用于离线单元测试
    fcntl = None

STATUS_PATH = os.environ.get("KWAF_SELF_STATUS_PATH", "/www/server/kwaf/data/self_update_status.json")
LOG_PATH = os.environ.get("KWAF_SELF_LOG_PATH", "/www/server/kwaf/data/self_update.log")
LOCK_PATH = os.environ.get("KWAF_SELF_LOCK_PATH", "/run/kwaf_self_update.lock")
PLUGIN_INFO_PATH = os.environ.get("KWAF_SELF_PLUGIN_INFO", "/www/server/panel/plugin/kwaf/info.json")
SOCKET_PATH = os.environ.get("KWAF_SELF_SOCKET", os.environ.get("KWAF_SOCKET", "/run/kwaf/kwafd.sock"))
INSTALL_TIMEOUT_SEC = int(os.environ.get("KWAF_SELF_TIMEOUT_SEC", "1200"))


def _read_log_tail(max_chars=3500):
    try:
        size = os.path.getsize(LOG_PATH)
        with open(LOG_PATH, "rb") as f:
            if size > max_chars * 3:
                f.seek(-max_chars * 3, os.SEEK_END)
            data = f.read().decode("utf-8", "replace")
        return data[-max_chars:]
    except Exception:
        return ""


def write_status(obj):
    obj = dict(obj)
    obj["updated_at"] = time.time()
    try:
        parent = os.path.dirname(STATUS_PATH)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = "%s.tmp.%d" % (STATUS_PATH, os.getpid())
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(tmp, STATUS_PATH)
    except Exception as e:
        print("[KWAF self-update] write status failed: %s" % e, file=sys.stderr)


def read_plugin_version():
    try:
        with open(PLUGIN_INFO_PATH, "r", encoding="utf-8") as f:
            return str(json.load(f).get("versions", "")).strip()
    except Exception:
        return ""


def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 256)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_sha256_text(text):
    m = re.search(r"\b([0-9a-fA-F]{64})\b", text or "")
    return m.group(1).lower() if m else ""


def download_file(url, dst, timeout=300):
    if not url.startswith("https://") and not (os.environ.get("KWAF_SELF_ALLOW_HTTP_TEST") == "1" and url.startswith("http://")):
        raise RuntimeError("拒绝非 HTTPS 下载地址：%s" % url)
    if shutil.which("curl"):
        p = subprocess.run(
            ["curl", "-fL", "--connect-timeout", "15", "--max-time", str(timeout), "--retry", "1", "-sS", "-o", dst, url],
            capture_output=True, text=True, timeout=timeout + 10, check=False,
        )
        if p.returncode != 0:
            raise RuntimeError("下载失败（curl rc=%d）：%s" % (p.returncode, (p.stderr or "")[-300:]))
        return
    import urllib.request
    with urllib.request.urlopen(url, timeout=min(timeout, 60)) as r, open(dst, "wb") as w:
        shutil.copyfileobj(r, w)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path, timeout=5):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s


def read_manual_bypass_once():
    conn = None
    try:
        if not os.path.exists(SOCKET_PATH):
            return None
        conn = _UnixHTTPConnection(SOCKET_PATH, timeout=5)
        conn.request("GET", "/api/health")
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        if resp.status == 200:
            d = json.loads(raw)
            if "manual_bypass" in d:
                return bool(d.get("manual_bypass"))
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return None


def check_daemon_health(retries=30, interval=3):
    """kwafd 启动后需加载 CRS，最多等待 retries*interval 秒。返回 (ok, info_dict)。"""
    last = {}
    for _ in range(max(1, retries)):
        conn = None
        try:
            if os.path.exists(SOCKET_PATH):
                conn = _UnixHTTPConnection(SOCKET_PATH, timeout=5)
                conn.request("GET", "/api/health")
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8", "replace")
                if resp.status == 200:
                    try:
                        last = json.loads(raw)
                    except Exception:
                        last = {}
                    return True, last
                last = {"http_status": resp.status}
        except Exception as e:
            last = {"error": str(e)[:160]}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(interval)
    return False, last


def _install_url_for(tag):
    override = os.environ.get("KWAF_SELF_INSTALL_URL", "").strip()
    if override:
        return override
    repo = os.environ.get("KWAF_REPO", "cocode-kumastudio/KWAF")
    return "https://github.com/%s/releases/download/%s/install.sh" % (repo, tag)


def main():
    if len(sys.argv) < 2:
        print("usage: self_update_runner.py <tag> [expected_sha256]", file=sys.stderr)
        return 2
    raw_tag = sys.argv[1].strip()
    if not re.fullmatch(r"v?\d+\.\d+\.\d+", raw_tag):
        print("invalid version tag: %s" % raw_tag, file=sys.stderr)
        return 2
    tag = "v" + raw_tag.lstrip("vV")
    target_ver = tag[1:]
    expected_api_sha = (sys.argv[2].strip().lower() if len(sys.argv) > 2 else "")

    os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
    lock_f = open(LOCK_PATH, "w") if os.name == "posix" else None
    if lock_f is not None and fcntl is not None:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            write_status({
                "running": False, "ok": False, "target": tag,
                "started_at": time.time(), "finished_at": time.time(),
                "message": "已有 KWAF 升级任务正在后台执行，本次请求未重复启动",
            })
            return 3

    started = time.time()
    pre_manual_bypass = None
    if os.environ.get("KWAF_SELF_SKIP_HEALTH") != "1":
        pre_manual_bypass = read_manual_bypass_once()
    tmp_dir = tempfile.mkdtemp(prefix="kwaf_self_update_")
    base_status = {"pid": os.getpid(), "target": tag, "started_at": started, "log_path": LOG_PATH}

    with open(LOG_PATH, "w", encoding="utf-8") as logf:
        logf.write("=== KWAF self update start, target=%s ===\n" % tag)
        logf.flush()
        write_status(dict(base_status, running=True, phase="prepare", message="正在下载并校验官方安装脚本...", log_tail=_read_log_tail()))
        try:
            script_path = os.path.join(tmp_dir, "install.sh")
            sum_path = script_path + ".sha256"
            install_url = _install_url_for(tag)
            logf.write("[step] 下载安装脚本: %s\n" % install_url)
            logf.flush()
            download_file(install_url, script_path)
            download_file(install_url + ".sha256", sum_path, timeout=60)
            with open(sum_path, "r", encoding="utf-8", errors="replace") as f:
                sum_text = f.read()
            expected_sha = parse_sha256_text(sum_text)
            actual_sha = sha256_file(script_path)
            if not expected_sha or actual_sha != expected_sha:
                raise RuntimeError("install.sh sha256 校验失败（期望 %s，实际 %s）" % (expected_sha or "missing", actual_sha))
            if expected_api_sha and expected_api_sha != actual_sha:
                raise RuntimeError("install.sh 与更新服务记录的 sha256 不一致，已中止执行")
            logf.write("[ok] install.sh sha256 校验通过: %s\n" % actual_sha)
            logf.flush()

            write_status(dict(base_status, running=True, phase="install", message="正在下载并安装 %s（保留配置与站点模式）..." % tag, log_tail=_read_log_tail()))
            cmd = ["bash", script_path.replace("\\", "/"), "--version", tag]
            logf.write("[step] 执行: bash install.sh --version %s\n\n" % tag)
            logf.flush()
            proc = subprocess.Popen(cmd, cwd=tmp_dir, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
            last_status_ts = 0.0
            while True:
                rc = proc.poll()
                if rc is not None:
                    break
                now = time.time()
                if now - started > INSTALL_TIMEOUT_SEC:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except Exception:
                        proc.kill()
                    raise RuntimeError("升级执行超过 %d 秒未完成，已终止" % INSTALL_TIMEOUT_SEC)
                if now - last_status_ts >= 10:
                    last_status_ts = now
                    write_status(dict(base_status, running=True, phase="install", message="正在安装 %s（约 1-3 分钟，请勿重复点击）..." % tag, log_tail=_read_log_tail()))
                time.sleep(2)

            logf.write("\n[step] install.sh 退出码: %s\n" % rc)
            logf.flush()
            if rc != 0:
                raise RuntimeError("安装脚本返回非零退出码 %s，未完成的步骤已停止；原配置仍保留，详见日志尾部" % rc)

            write_status(dict(base_status, running=True, phase="verify", message="安装脚本已完成，正在核对版本与核心服务健康状态...", log_tail=_read_log_tail()))
            installed = read_plugin_version()
            for _ in range(10):
                if installed == target_ver:
                    break
                time.sleep(2)
                installed = read_plugin_version()

            health_ok = True
            health_info = {}
            if os.environ.get("KWAF_SELF_SKIP_HEALTH") != "1":
                health_ok, health_info = check_daemon_health(retries=30, interval=3)
                # 若升级前并未处于临时直连，而升级过程中被外部中断切成 manual_bypass，自动恢复原接管（站点 mode 不变）
                if health_ok and pre_manual_bypass is False and health_info.get("manual_bypass") is True:
                    logf.write("\n[recover] 检测到升级过程中进入 manual_bypass 临时直连，正在恢复原端口接管...\n")
                    logf.flush()
                    try:
                        conn = _UnixHTTPConnection(SOCKET_PATH, timeout=90)
                        body = json.dumps({"enable": False}).encode("utf-8")
                        conn.request("POST", "/api/protection/bypass", body=body, headers={"Content-Type": "application/json"})
                        resp = conn.getresponse()
                        raw = resp.read().decode("utf-8", "replace")
                        logf.write("[recover] %s\n" % raw[:500])
                        logf.flush()
                        conn.close()
                    except Exception as e:
                        logf.write("[recover] 恢复接管请求异常: %s\n" % e)
                        logf.flush()
                    health_ok, health_info = check_daemon_health(retries=15, interval=3)

            finished = time.time()
            ver_ok = (installed == target_ver)
            ok = ver_ok and health_ok
            if ok:
                msg = "已成功升级到 %s（kwafd 健康检查通过）" % tag
            elif not ver_ok:
                msg = "安装脚本已执行，但插件目录版本仍为 %s（目标 %s），请刷新页面确认" % (installed or "未知", tag)
            else:
                msg = "插件已更新到 %s，但 kwafd 健康检查暂未通过，请稍候在面板查看核心状态" % tag

            logf.write("\n=== KWAF self update finished, ok=%s, installed=%s ===\n" % (ok, installed))
            logf.flush()
            write_status(dict(
                base_status, running=False, ok=ok, exit_code=rc,
                phase="done", installed_version=installed,
                finished_at=finished, message=msg,
                log_tail=_read_log_tail(), health=health_info,
            ))
            return 0 if ok else 4
        except Exception as e:
            logf.write("\n[ERROR] %s\n" % str(e))
            logf.flush()
            write_status(dict(
                base_status, running=False, ok=False, exit_code=1,
                phase="failed", finished_at=time.time(),
                message="升级未完成：%s" % str(e)[:300],
                log_tail=_read_log_tail(),
            ))
            return 1
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            if lock_f is not None:
                try:
                    lock_f.close()
                except Exception:
                    pass


if __name__ == "__main__":
    sys.exit(main())
