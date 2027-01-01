#!/usr/bin/env python3
"""KWAF 官网与插件共用的更新检查后端（纯标准库，无第三方依赖）。

路由：
  GET /api/health                    服务与缓存健康状态
  GET /api/update/check?current=X.Y.Z  更新检查（版本比较、Release 说明、下载与 SHA-256）
  GET /api/update/latest               GitHub Release 兼容格式（latest release 原始字段 + sha256）
  GET /api/releases/latest             同 /api/update/latest

运行：
  python3 kwaf_update_api.py --config /path/to/config.json
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import deque
import ipaddress
import json
import os
import re
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
CUR_PARAM_RE = re.compile(r"^[vV0-9][A-Za-z0-9.\-+]{0,39}$")
SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")


def parse_version(text):
    """返回可比较元组 ((major, minor, patch, extra), prerelease_tuple)；非法返回 None。"""
    m = VERSION_RE.match(str(text or "").strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) < 4:
        nums.append(0)
    pre = m.group(2)
    if pre is None:
        pre_key = (1,)
    else:
        pre_key = (0,) + tuple((1, int(p)) if p.isdigit() else (0, p) for p in pre.split("."))
    return (tuple(nums), pre_key)


def is_newer(latest, current):
    lv = parse_version(latest)
    cv = parse_version(current)
    if lv is None or cv is None:
        return False
    return lv > cv


class GitHubReleaseCache:
    """带内存 + 磁盘缓存、ETag 304 校验、后台定时刷新与 stale 兜底的 Release 缓存。"""

    def __init__(self, cfg):
        self.repo = str(cfg.get("repo") or "cocode-kumastudio/KWAF")
        self.cache_ttl = max(30, int(cfg.get("cache_ttl_sec", 300)))
        self.timeout = max(3, int(cfg.get("fetch_timeout_sec", 10)))
        self.data_dir = cfg["data_dir"]
        self.cache_file = os.path.join(self.data_dir, "release_cache.json")
        self.gh_proxy = str(cfg.get("github_proxy") or "").strip()
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._stop = threading.Event()
        self.release = None
        self.sha256_map = {}
        self.etag = ""
        self.fetched_at = 0.0
        self.last_attempt_at = 0.0
        self.last_error = ""
        self.refresh_count = 0
        self.refresh_ok_count = 0
        self._load_disk()

        handlers = []
        if self.gh_proxy:
            handlers.append(urllib.request.ProxyHandler({"http": self.gh_proxy, "https": self.gh_proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def _load_disk(self):
        try:
            with open(self.cache_file, "r", encoding="utf-8") as f:
                d = json.load(f)
            rel = d.get("release")
            if isinstance(rel, dict) and rel.get("tag_name"):
                with self._lock:
                    self.release = rel
                    self.sha256_map = d.get("sha256_map") or {}
                    self.etag = d.get("etag") or ""
                    self.fetched_at = float(d.get("fetched_at") or 0)
        except FileNotFoundError:
            pass
        except Exception as e:
            self.last_error = "disk cache read failed: %s" % str(e)[:120]

    def _save_disk(self):
        payload = {
            "release": self.release,
            "sha256_map": self.sha256_map,
            "etag": self.etag,
            "fetched_at": self.fetched_at,
        }
        tmp = self.cache_file + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
        os.chmod(tmp, 0o640)
        os.replace(tmp, self.cache_file)

    def _fetch_text(self, url, max_bytes=8192):
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "KWAF-Update-API/1.0 (+%s)" % self.repo},
        )
        with self._opener.open(req, timeout=self.timeout) as resp:
            return resp.read(max_bytes).decode("utf-8", errors="replace")

    def _collect_sha256(self, release):
        result = {}
        assets = release.get("assets") or []
        sha_assets = [a for a in assets if str(a.get("name", "")).endswith(".sha256")]
        asset_names = {str(a.get("name")) for a in assets}

        def fetch_one(a):
            name = str(a.get("name"))
            url = a.get("browser_download_url")
            if not url:
                return None
            try:
                txt = self._fetch_text(url)
                m = SHA256_RE.search(txt)
                if not m:
                    return None
                digest = m.group(1).lower()
                target = None
                parts = txt.split()
                for idx, tok in enumerate(parts):
                    if tok.lower() == m.group(1).lower() and idx + 1 < len(parts):
                        cand = os.path.basename(parts[idx + 1].lstrip("*"))
                        if cand in asset_names:
                            target = cand
                            break
                if not target and name[:-7] in asset_names:
                    target = name[:-7]
                return (target or name, digest)
            except Exception:
                return None

        if sha_assets:
            with ThreadPoolExecutor(max_workers=min(8, len(sha_assets))) as pool:
                for item in pool.map(fetch_one, sha_assets):
                    if item:
                        result[item[0]] = item[1]
        return result

    def refresh(self, force=False):
        with self._refresh_lock:
            now = time.time()
            with self._lock:
                if not force and self.release is not None and now - self.fetched_at < self.cache_ttl:
                    return True
                etag = self.etag if self.release is not None else ""
            with self._lock:
                self.last_attempt_at = now
                self.refresh_count += 1

            url = "https://api.github.com/repos/%s/releases/latest" % self.repo
            headers = {
                "Accept": "application/vnd.github+json",
                "User-Agent": "KWAF-Update-API/1.0 (+%s)" % self.repo,
                "X-GitHub-Api-Version": "2022-11-28",
            }
            if etag:
                headers["If-None-Match"] = etag
            req = urllib.request.Request(url, headers=headers)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    code = getattr(resp, "status", resp.getcode())
                    if code == 304:
                        with self._lock:
                            self.fetched_at = time.time()
                            self.last_error = ""
                            self._save_disk()
                        return True
                    raw = resp.read(4 * 1024 * 1024)
                    new_etag = resp.headers.get("ETag", "")
                data = json.loads(raw.decode("utf-8"))
                tag = str(data.get("tag_name") or "")
                if data.get("draft") or data.get("prerelease") or not VERSION_RE.match(tag):
                    raise ValueError("unexpected latest release tag: %r" % tag)
                sha_map = self._collect_sha256(data)
                with self._lock:
                    self.release = data
                    self.sha256_map = sha_map
                    self.etag = new_etag or etag
                    self.fetched_at = time.time()
                    self.last_error = ""
                    self.refresh_ok_count += 1
                    self._save_disk()
                return True
            except urllib.error.HTTPError as e:
                if e.code == 304 and etag:
                    with self._lock:
                        self.fetched_at = time.time()
                        self.last_error = ""
                        self._save_disk()
                    return True
                err = "GitHub HTTP %s" % e.code
            except Exception as e:
                err = "GitHub fetch failed: %s" % str(e)[:160]
            with self._lock:
                self.last_error = err
            return False

    def start_background(self):
        self.refresh(force=True)

        def loop():
            tick = max(10, min(60, self.cache_ttl // 5))
            while not self._stop.wait(tick):
                with self._lock:
                    due = time.time() - self.fetched_at >= self.cache_ttl
                if due:
                    self.refresh(force=False)

        t = threading.Thread(target=loop, name="release-refresh", daemon=True)
        t.start()
        return t

    def stop(self):
        self._stop.set()

    def _enriched_assets(self):
        out = []
        for a in self.release.get("assets") or []:
            name = str(a.get("name") or "")
            item = {
                "name": name,
                "size": int(a.get("size") or 0),
                "content_type": a.get("content_type") or "",
                "browser_download_url": a.get("browser_download_url") or "",
                "download_count": int(a.get("download_count") or 0),
            }
            if name in self.sha256_map:
                item["sha256"] = self.sha256_map[name]
            out.append(item)
        return out

    def check_response(self, current):
        now = time.time()
        with self._lock:
            if self.release is None:
                return None
            tag_name = str(self.release.get("tag_name") or "")
            latest_version = tag_name.lstrip("vV")
            age = max(0.0, now - self.fetched_at)
            stale = bool(self.last_error) and age > self.cache_ttl
            rel = self.release
            packages = {}
            key_map = {
                "kwaf-bt-plugin-amd64.zip": "plugin_amd64",
                "kwaf-bt-plugin-arm64.zip": "plugin_arm64",
                "kwaf-plugin-source-only.zip": "plugin_source",
                "kwafd-linux-amd64": "kwafd_amd64",
                "kwafd-linux-arm64": "kwafd_arm64",
                "install.sh": "install_script",
            }
            for a in rel.get("assets") or []:
                k = key_map.get(str(a.get("name")))
                if k:
                    packages[k] = a.get("browser_download_url") or ""
            html_url = rel.get("html_url") or ("https://github.com/%s/releases" % self.repo)
            notes = rel.get("body") or ""
            update_available = bool(current) and is_newer(latest_version, current)
            return {
                "status": True,
                "ok": True,
                "service": "kwaf-update-api",
                "repo": self.repo,
                "current_version": current or "",
                "latest_version": latest_version,
                "tag_name": tag_name,
                "name": rel.get("name") or tag_name,
                "update_available": update_available,
                "has_update": update_available,
                "prerelease": bool(rel.get("prerelease")),
                "published_at": rel.get("published_at") or "",
                "html_url": html_url,
                "release_url": html_url,
                "changelog_url": "https://github.com/%s/blob/main/CHANGELOG.md" % self.repo,
                "notes": notes,
                "body": notes,
                "assets": self._enriched_assets(),
                "packages": packages,
                "download_url": packages.get("plugin_amd64") or html_url,
                "install_command": "curl -fsSLO https://raw.githubusercontent.com/%s/main/install.sh && bash install.sh" % self.repo,
                "source": "stale-cache" if stale else "github-cache",
                "stale": stale,
                "cache_age_sec": int(age),
                "cache_ttl_sec": self.cache_ttl,
                "checked_at": int(self.fetched_at),
                "server_time": int(now),
            }

    def latest_release_github_format(self):
        with self._lock:
            if self.release is None:
                return None
            d = dict(self.release)
            d["assets"] = self._enriched_assets()
            return d

    def health(self):
        with self._lock:
            age = max(0.0, time.time() - self.fetched_at) if self.fetched_at else None
            return {
                "status": True,
                "service": "kwaf-update-api",
                "repo": self.repo,
                "has_cache": self.release is not None,
                "latest_tag": (self.release or {}).get("tag_name") if self.release else None,
                "cache_age_sec": int(age) if age is not None else None,
                "cache_fresh": (age is not None and age <= self.cache_ttl),
                "last_error": self.last_error or None,
                "last_attempt_at": int(self.last_attempt_at) if self.last_attempt_at else None,
                "checked_at": int(self.fetched_at) if self.fetched_at else None,
                "refresh_count": self.refresh_count,
                "refresh_ok_count": self.refresh_ok_count,
            }


class RateLimiter:
    def __init__(self, per_min):
        self.limit = max(0, int(per_min))
        self._lock = threading.Lock()
        self._hits = {}

    def allow(self, ip):
        if self.limit <= 0:
            return True
        now = time.time()
        cutoff = now - 60.0
        with self._lock:
            q = self._hits.get(ip)
            if q is None:
                if len(self._hits) > 10000:
                    for k in list(self._hits.keys())[:2000]:
                        if not self._hits[k] or self._hits[k][-1] < cutoff:
                            self._hits.pop(k, None)
                q = deque()
                self._hits[ip] = q
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


def make_handler(cache, limiter):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "KWAFUpdateAPI/1.0"

        def log_message(self, fmt, *args):
            sys.stderr.write("%s - %s\n" % (self.log_date_time_string(), fmt % args))
            sys.stderr.flush()

        def _cors_headers(self):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, X-KWAF-Version")
            self.send_header("Access-Control-Max-Age", "86400")

        def _send_json(self, code, obj, cache_control="no-store", head_only=False):
            body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Content-Type-Options", "nosniff")
            self._cors_headers()
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _client_ip(self):
            peer = self.client_address[0] if self.client_address else ""
            if peer in ("127.0.0.1", "::1"):
                cand = (self.headers.get("X-Real-IP") or "").strip()
                if cand:
                    try:
                        return str(ipaddress.ip_address(cand))
                    except ValueError:
                        pass
            return peer

        def _is_local_direct(self):
            peer = self.client_address[0] if self.client_address else ""
            return peer in ("127.0.0.1", "::1") and not (self.headers.get("X-Real-IP") or "").strip()

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self._cors_headers()
            self.end_headers()

        def do_HEAD(self):
            self.do_GET(head_only=True)

        def do_POST(self):
            self._send_json(405, {"status": False, "ok": False, "message": "method not allowed, use GET"})

        def do_GET(self, head_only=False):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            if path in ("/api/health", "/api/update/health"):
                self._send_json(200, cache.health(), head_only=head_only)
                return

            if path in ("/api", "/api/v1", "/api/update"):
                self._send_json(
                    200,
                    {
                        "status": True,
                        "service": "kwaf-update-api",
                        "endpoints": {
                            "check": "/api/update/check?current=27.1.0",
                            "latest": "/api/update/latest",
                            "github_compatible_latest": "/api/releases/latest",
                            "health": "/api/health",
                        },
                    },
                    cache_control="public, max-age=300",
                    head_only=head_only,
                )
                return

            if path in ("/api/update/latest", "/api/releases/latest"):
                if limiter.allow(self._client_ip()):
                    d = cache.latest_release_github_format()
                    if d is None:
                        cache.refresh(force=True)
                        d = cache.latest_release_github_format()
                    if d is not None:
                        self._send_json(200, d, cache_control="public, max-age=60", head_only=head_only)
                    else:
                        self._send_json(503, {"status": False, "ok": False, "message": "release information temporarily unavailable"}, head_only=head_only)
                else:
                    self._send_json(429, {"status": False, "ok": False, "message": "rate limit exceeded"}, head_only=head_only)
                return

            if path in ("/api/update/check", "/api/v1/update/check"):
                if not limiter.allow(self._client_ip()):
                    self._send_json(429, {"status": False, "ok": False, "message": "rate limit exceeded"}, head_only=head_only)
                    return
                current = ""
                for key in ("current", "version"):
                    vals = qs.get(key)
                    if vals and vals[0]:
                        current = vals[0].strip()
                        break
                if not current:
                    current = (self.headers.get("X-KWAF-Version") or "").strip()
                if len(current) > 40 or (current and not CUR_PARAM_RE.match(current)):
                    self._send_json(400, {"status": False, "ok": False, "message": "invalid current version parameter"}, head_only=head_only)
                    return

                # 本机运维可直接刷新；外部请求始终读缓存，避免被用来打爆 GitHub 配额
                if self._is_local_direct() and qs.get("refresh") in (["1"], ["true"]):
                    cache.refresh(force=True)

                with cache._lock:
                    has_cache = cache.release is not None
                    expired = time.time() - cache.fetched_at >= cache.cache_ttl
                if not has_cache or (expired and cache.fetched_at == 0):
                    cache.refresh(force=True)

                data = cache.check_response(current)
                if data is None:
                    self._send_json(503, {"status": False, "ok": False, "message": "release information temporarily unavailable"}, head_only=head_only)
                else:
                    self._send_json(200, data, cache_control="no-store", head_only=head_only)
                return

            self._send_json(404, {"status": False, "ok": False, "message": "not found"}, head_only=head_only)

    return Handler


def main():
    ap = argparse.ArgumentParser(description="KWAF 更新检查后端")
    ap.add_argument("--config", default=os.environ.get("KWAF_UPDATE_CONFIG", "config.json"))
    args = ap.parse_args()
    cfg_path = os.path.abspath(args.config)
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    data_dir = cfg.get("data_dir") or "./data"
    if not os.path.isabs(data_dir):
        data_dir = os.path.join(os.path.dirname(cfg_path), data_dir)
    cfg["data_dir"] = os.path.abspath(data_dir)
    os.makedirs(cfg["data_dir"], exist_ok=True)

    cache = GitHubReleaseCache(cfg)
    limiter = RateLimiter(cfg.get("rate_limit_per_min", 60))
    host = str(cfg.get("listen_host") or "127.0.0.1")
    port = int(cfg.get("listen_port") or 18091)
    httpd = ThreadingHTTPServer((host, port), make_handler(cache, limiter))
    httpd.daemon_threads = True

    def shutdown(_signum, _frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    cache.start_background()
    print("kwaf-update-api listening on %s:%d, data_dir=%s" % (host, port, cfg["data_dir"]), flush=True)
    try:
        httpd.serve_forever(poll_interval=1)
    finally:
        cache.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
