#!/usr/bin/env python3
"""KWAF Docker 入口脚本：初始化数据卷默认配置、社区规则、可选 socat 管理桥接并守护 kwafd 子进程。

设计原则：
- NginxManaged 强制为 False：容器内核心直接监听 80/443 做独立反代，绝不改写宿主或宝塔 vhost。
- 首次启动生成 /data/config.json，后续重启保留用户在面板/接口中对策略做的全部修改。
- 默认防护模式 MODE=observe（只记录不拦截），验证误报后改为 block 即可正式拦截。
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time

DATA_DIR = "/data"
KWAF_BIN = "/opt/kwaf/kwafd"
CFG_PATH = os.path.join(DATA_DIR, "config.json")
RULES_DIR = os.path.join(DATA_DIR, "rules", "custom")


def env_bool(name, default):
    v = os.environ.get(name)
    if v is None or v == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def seed_rules():
    os.makedirs(RULES_DIR, exist_ok=True)
    src = "/opt/kwaf/community-rules"
    if os.path.isdir(src):
        for fn in sorted(os.listdir(src)):
            if not fn.endswith(".conf"):
                continue
            dst = os.path.join(RULES_DIR, fn)
            if not os.path.exists(dst):
                shutil.copy2(os.path.join(src, fn), dst)


def seed_config():
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.isfile(CFG_PATH):
        # 已存在配置时不覆盖用户策略，仅确保独立反代标志不被宝塔模式污染
        try:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                cur = json.load(f)
            changed = False
            if cur.get("nginx_managed") is not False:
                cur["nginx_managed"] = False
                changed = True
            if changed:
                tmp = CFG_PATH + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(cur, f, ensure_ascii=False, indent=2)
                os.replace(tmp, CFG_PATH)
        except Exception as e:
            print("[kwaf-docker] 读取已有配置告警：%s" % e, flush=True)
        return

    upstream = os.environ.get("UPSTREAM_HTTP", "http://host.docker.internal:8080").strip()
    domains = [d.strip().lower() for d in os.environ.get("SITE_DOMAINS", "localhost").split(",") if d.strip()]
    if not domains:
        domains = ["localhost"]
    mode = os.environ.get("MODE", "observe").strip()
    if mode not in ("block", "observe"):
        mode = "observe"

    sites = {}
    for dom in domains:
        sc = {
            "name": dom,
            "domains": [dom],
            "mode": mode,
            "upstream_http": upstream,
            "upstream_timeout_sec": 0,
            "tech_stack_prune": env_bool("TECH_STACK_PRUNE", False),
        }
        ssl_cert = os.environ.get("SSL_CERT", "").strip()
        ssl_key = os.environ.get("SSL_KEY", "").strip()
        if ssl_cert and ssl_key:
            sc["ssl_cert"] = ssl_cert
            sc["ssl_key"] = ssl_key
            sc["has_https"] = True
            if os.environ.get("UPSTREAM_HTTPS", "").strip():
                sc["upstream_https"] = os.environ["UPSTREAM_HTTPS"].strip()
        sites[dom] = sc

    cfg = {
        "proxy_enabled": True,
        "nginx_managed": False,
        "http_listen": os.environ.get("HTTP_LISTEN", ":80"),
        "https_listen": os.environ.get("HTTPS_LISTEN", ":443"),
        "upstream_http": upstream,
        "upstream_https": os.environ.get("UPSTREAM_HTTPS", ""),
        "sites": sites,
        "metrics_listen": "127.0.0.1:19190",
        "mirror_listen": os.environ.get("MIRROR_LISTEN", "127.0.0.1:18081"),
        "mirror_enabled": env_bool("MIRROR_ENABLED", False),
        "trusted_proxies": [x.strip() for x in os.environ.get("TRUSTED_PROXIES", "127.0.0.1/32,172.16.0.0/12,10.0.0.0/8").split(",") if x.strip()],
    }
    tmp = CFG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CFG_PATH)
    print("[kwaf-docker] 已生成初始配置 %s（模式=%s，回源=%s，域名=%s）" % (CFG_PATH, mode, upstream, ",".join(domains)), flush=True)


def main():
    os.makedirs(os.path.dirname(os.environ.get("KWAF_SOCKET", "/run/kwaf/kwafd.sock")), exist_ok=True)
    for d in ("data", "logs", "backups", "vhost"):
        os.makedirs(os.path.join(DATA_DIR, d), exist_ok=True)
    seed_rules()
    seed_config()

    children = []
    if env_bool("ADMIN_TCP_ENABLE", True):
        sock = os.environ.get("KWAF_SOCKET", "/run/kwaf/kwafd.sock")
        tcp_port = os.environ.get("ADMIN_TCP_PORT", "19443")
        children.append(subprocess.Popen(
            ["socat", "TCP-LISTEN:%s,fork,reuseaddr" % tcp_port, "UNIX-CONNECT:%s" % sock],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        print("[kwaf-docker] 管理 API 桥接已启动：容器内 %s -> %s（请勿在公网直接映射管理端口）" % (tcp_port, sock), flush=True)

    metrics_fwd_port = os.environ.get("METRICS_FORWARD_PORT", "19191").strip()
    if metrics_fwd_port:
        # kwafd 强制 metrics 监听回环；容器内用 socat 转发到独立端口供 compose 映射到宿主机回环
        children.append(subprocess.Popen(
            ["socat", "TCP-LISTEN:%s,bind=0.0.0.0,fork,reuseaddr" % metrics_fwd_port, "TCP:127.0.0.1:19190"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        print("[kwaf-docker] Prometheus 指标桥接：容器端口 %s -> 127.0.0.1:19190" % metrics_fwd_port, flush=True)

    kwafd = subprocess.Popen([KWAF_BIN], env=os.environ.copy())

    def handle_signal(signum, frame):
        if kwafd.poll() is None:
            try:
                kwafd.send_signal(signum)
            except Exception:
                pass

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    rc = 0
    try:
        rc = kwafd.wait()
    finally:
        for c in children:
            if c.poll() is None:
                c.terminate()
                try:
                    c.wait(timeout=3)
                except Exception:
                    c.kill()
    sys.exit(rc)


if __name__ == "__main__":
    main()
