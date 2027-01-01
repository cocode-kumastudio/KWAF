"""
KWAF 宝塔插件后端
职责：仅做管理面转发、站点列表读取、权限上下文透传与应急控制。
所有 HTTP 流量检测与转发均由独立的 kwafd（Go + Coraza + OWASP CRS）进程完成。
插件通过 Unix Domain Socket (/run/kwaf/kwafd.sock) 与 kwafd 通信，不暴露额外网络端口。
"""
import http.client
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
SOCKET_PATH = "/run/kwaf/kwafd.sock"
VHOST_DIR = "/www/server/panel/vhost/nginx"
BT_DB = "/www/server/panel/data/default.db"
BT_THEME_JSON = "/www/server/panel/data/panel_asset.json"
AGREEMENT_FILE = "/www/server/kwaf/data/agreement.json"
AGREEMENT_VERSION = "1.0"


def _read_bt_theme():
    """读取宝塔主题 JSON 配置（panel_asset.json），失败时返回安全默认值。"""
    fallback = {
        "theme": {"preset": "light", "color": "#20a53a", "view": "default"},
        "interface": {"rounded": "smaller", "content_opacity": 85, "is_show_bg": True},
    }
    try:
        with open(BT_THEME_JSON, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return d
    except Exception:
        pass
    return fallback

_SAFE_NAME = re.compile(r"^[a-zA-Z0-9._*-]{1,128}$")


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path, timeout=25):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s


def _call_daemon(path, method="GET", payload=None, timeout=30):
    if not os.path.exists(SOCKET_PATH):
        return {"ok": False, "error": "KWAF 核心服务未运行（管理套接字不存在），请在设置页启动 KWAF 服务。"}
    conn = None
    try:
        conn = _UnixHTTPConnection(SOCKET_PATH, timeout=timeout)
        body = None
        headers = {}
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                return data
            return {"ok": True, "data": data}
        except ValueError:
            return {"ok": False, "error": "KWAF 核心服务返回了非 JSON 内容（HTTP %s）" % resp.status}
    except Exception as e:
        return {"ok": False, "error": "连接 KWAF 核心服务失败：%s" % str(e)}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _wrap(res, default_ok_msg="操作成功"):
    if not isinstance(res, dict):
        return {"status": False, "msg": "服务返回格式异常"}
    ok = bool(res.get("ok", False))
    msg = res.get("msg") or res.get("error") or (default_ok_msg if ok else "操作失败")
    out = dict(res)
    out["status"] = ok
    out["msg"] = msg
    return out


def _get(get, key, default=""):
    if get is None:
        return default
    try:
        if hasattr(get, "get"):
            v = get.get(key, default)
        else:
            v = getattr(get, key, default)
    except Exception:
        v = default
    if v is None:
        return default
    return v


def _to_bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _to_int(v, default=0):
    try:
        return int(float(v))
    except Exception:
        return default


def _nginx_installed():
    paths = ["/www/server/nginx/sbin/nginx", "/usr/sbin/nginx", "/usr/local/sbin/nginx"]
    return any(os.path.isfile(p) for p in paths) or (shutil.which("nginx") is not None)


def _official_waf_present():
    return os.path.isdir("/www/server/panel/plugin/btwaf") or os.path.exists("/www/server/btwaf")


def _official_waf_summary():
    """优先读取核心轻量冲突摘要（区分目录残留与活动钩子），服务不在时降级为静态目录判断。"""
    res = _call_daemon("/api/conflicts/summary", "GET", timeout=6)
    if isinstance(res, dict) and res.get("ok") and isinstance(res.get("summary"), dict):
        return res["summary"]
    return {
        "scanned_at": 0,
        "blocker_count": 0,
        "warning_count": 0,
        "info_count": 0,
        "btwaf_installed": _official_waf_present(),
        "btwaf_hooks_active": os.path.isfile(os.path.join(VHOST_DIR, "btwaf.conf")),
        "btwaf_quarantined": False,
        "top_message": "KWAF 核心服务未连接，冲突摘要为静态粗略判断",
    }


def _run_offline_conflict_cli(flag_name, confirm, extra_args=None, timeout=120):
    """守护进程不可用时（如卸载收尾阶段）调用 kwafd 离线维护命令，返回解析后的 dict。"""
    bin_path = "/www/server/kwaf/kwafd"
    if not os.path.isfile(bin_path):
        return {"ok": False, "error": "未找到离线命令行工具 %s" % bin_path}
    cmd = [bin_path, flag_name]
    if confirm:
        cmd += ["--confirm", confirm]
    if extra_args:
        cmd += list(extra_args)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or "").strip().splitlines()
        for line in reversed(out):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                data = json.loads(line)
                if isinstance(data, dict):
                    return data
        return {"ok": False, "error": "离线命令未返回有效 JSON：%s" % ((p.stderr or p.stdout or "")[-300:])}
    except Exception as e:
        return {"ok": False, "error": "执行离线维护命令异常：%s" % str(e)}


def _read_agreement():
    try:
        with open(AGREEMENT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_agreement(data):
    d = os.path.dirname(AGREEMENT_FILE)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = "%s.tmp.%d" % (AGREEMENT_FILE, os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, AGREEMENT_FILE)


def _list_bt_sites():
    """从宝塔数据库（只读）与 vhost 目录收集站点列表，返回统一列表。"""
    sites = {}
    if os.path.isfile(BT_DB):
        try:
            conn = sqlite3.connect("file:%s?mode=ro" % BT_DB, uri=True, timeout=3)
            cur = conn.cursor()
            rows = cur.execute("SELECT * FROM sites").fetchall()
            cols = [d[0] for d in cur.description]
            for row in rows:
                rec = dict(zip(cols, row))
                name = str(rec.get("name") or "").strip()
                if not name:
                    continue
                status = rec.get("status", 1)
                running = str(status) == "1" or status is True
                sites[name] = {
                    "name": name,
                    "path": rec.get("path", ""),
                    "status": 1 if running else 0,
                    "ps": rec.get("ps", ""),
                    "vhost_file": os.path.join(VHOST_DIR, name + ".conf"),
                    "has_vhost": os.path.isfile(os.path.join(VHOST_DIR, name + ".conf")),
                    "domains": [],
                    "source": "bt_db",
                }
            conn.close()
        except Exception:
            pass

    vhosts_on_disk = set()
    if os.path.isdir(VHOST_DIR):
        for fn in sorted(os.listdir(VHOST_DIR)):
            if not fn.endswith(".conf"):
                continue
            base = fn[:-5]
            if base.startswith("0.") or base in ("default", "phpmyadmin", "phpfpm_status", "waf2monitor_data", "00-kwaf-realip") or base.startswith("kwaf_"):
                continue
            try:
                with open(os.path.join(VHOST_DIR, fn), "r", encoding="utf-8", errors="ignore") as _f:
                    _txt_head = _f.read()
                if not re.search(r"(?m)^\s*server\s*\{", _txt_head):
                    continue
            except Exception:
                pass
            vhosts_on_disk.add(base)
            full = os.path.join(VHOST_DIR, fn)
            if base not in sites:
                sites[base] = {
                    "name": base,
                    "path": "",
                    "status": 1,
                    "ps": "Nginx 配置文件站点",
                    "vhost_file": full,
                    "has_vhost": True,
                    "domains": [],
                    "source": "vhost",
                }
            else:
                sites[base]["has_vhost"] = True

    for name, info in sites.items():
        domains = []
        vf = info["vhost_file"]
        if info["has_vhost"] and os.path.isfile(vf):
            try:
                with open(vf, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                for m in re.finditer(r"(?mi)^\s*server_name\s+([^;]+);", txt):
                    for tok in m.group(1).split():
                        d = tok.strip('"\'').lower()
                        if d and d != "_" and "$" not in d and re.match(r"^[a-z0-9.*-]+$", d):
                            if d not in domains:
                                domains.append(d)
            except Exception:
                pass
        if name not in [d for d in domains]:
            info["display_name"] = name
        info["domains"] = domains
        info["has_domain"] = bool(domains)
    out = sorted(sites.values(), key=lambda x: x["name"])
    return out


_KWAF_HOME = "/www/server/kwaf"
_MENU_FLAG_PATH = os.path.join(_KWAF_HOME, "menu_enabled.flag")
_CRS_STATUS_PATH = os.path.join(_KWAF_HOME, "data", "crs_update_status.json")
_CRS_LOG_PATH = os.path.join(_KWAF_HOME, "data", "crs_update.log")


def _menu_script_path():
    """返回当前最新可用的 kwaf_menu.py 路径（优先插件目录副本，并同步到 KWAF_HOME 供看门狗调用）。"""
    plugin_copy = os.path.join(PLUGIN_DIR, "kwaf_menu.py")
    home_copy = os.path.join(_KWAF_HOME, "kwaf_menu.py")
    src = plugin_copy if os.path.isfile(plugin_copy) else (home_copy if os.path.isfile(home_copy) else "")
    if src and os.path.abspath(plugin_copy) != os.path.abspath(home_copy) and os.path.isfile(plugin_copy):
        try:
            os.makedirs(_KWAF_HOME, exist_ok=True)
            if not os.path.isfile(home_copy) or open(plugin_copy, "rb").read() != open(home_copy, "rb").read():
                shutil.copy2(plugin_copy, home_copy)
                os.chmod(home_copy, 0o755)
        except Exception:
            pass
    return src


def _pid_alive(pid):
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def _read_crs_status():
    try:
        with open(_CRS_STATUS_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _write_crs_status(obj):
    tmp = _CRS_STATUS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, _CRS_STATUS_PATH)


# ==================== 面板在线检查与一键升级 ====================
_SELF_UPDATE_API = "https://waf.kuma2.cn/api/update/check"
_SELF_UPDATE_GH_LATEST = "https://api.github.com/repos/cocode-kumastudio/KWAF/releases/latest"
_SELF_UPDATE_REPO = "cocode-kumastudio/KWAF"
_SELF_UPDATE_INSTALL_URL_TMPL = "https://github.com/cocode-kumastudio/KWAF/releases/download/%s/install.sh"
_SELF_UPDATE_STATUS_PATH = os.path.join(_KWAF_HOME, "data", "self_update_status.json")
_SELF_UPDATE_LOG_PATH = os.path.join(_KWAF_HOME, "data", "self_update.log")
_SELF_UPDATE_CACHE_TTL = 120
_SELF_UPDATE_CACHE = {"ts": 0.0, "data": None}
_SELF_UPDATE_CACHE_LOCK = threading.Lock()


def _read_plugin_version():
    try:
        with open(os.path.join(PLUGIN_DIR, "info.json"), "r", encoding="utf-8") as f:
            return str(json.load(f).get("versions", "")).strip() or "0.0.0"
    except Exception:
        return "0.0.0"


def _ver_tuple(v):
    nums = []
    for part in str(v or "").strip().lstrip("vV").split(".")[:3]:
        m = re.match(r"^(\d+)", part)
        nums.append(int(m.group(1)) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def _http_get_json(url, timeout=8):
    req = urllib.request.Request(url, headers={
        "User-Agent": "KWAF-Panel-Updater/" + _read_plugin_version(),
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(2 * 1024 * 1024)
    return json.loads(raw.decode("utf-8", "replace"))


def _fetch_update_info(current, force=False):
    """优先查询 waf.kuma2.cn 更新服务，失败回退 GitHub latest release；120s 结果缓存。"""
    now = time.time()
    with _SELF_UPDATE_CACHE_LOCK:
        cached = _SELF_UPDATE_CACHE.get("data")
        if not force and cached and now - float(_SELF_UPDATE_CACHE.get("ts") or 0) < _SELF_UPDATE_CACHE_TTL:
            d = dict(cached)
            d["current_version"] = current
            d["update_available"] = _ver_tuple(d.get("latest_version")) > _ver_tuple(current)
            return d

    result = None
    errors = []
    try:
        url = _SELF_UPDATE_API + "?current=" + urllib.parse.quote(str(current or "0.0.0"))
        d = _http_get_json(url, timeout=8)
        latest = str(d.get("latest_version") or "").strip().lstrip("vV")
        if (d.get("ok") or d.get("status")) and re.fullmatch(r"\d+\.\d+\.\d+", latest):
            tag = "v" + latest
            install_sha = ""
            for a in d.get("assets") or []:
                if isinstance(a, dict) and a.get("name") == "install.sh" and a.get("sha256"):
                    install_sha = str(a["sha256"]).strip().lower()
                    break
            install_url = str((d.get("packages") or {}).get("install_script") or "")
            allowed_prefix = "https://github.com/%s/releases/download/" % _SELF_UPDATE_REPO
            if not install_url.startswith(allowed_prefix):
                install_url = _SELF_UPDATE_INSTALL_URL_TMPL % tag
            result = {
                "ok": True,
                "current_version": current,
                "latest_version": latest,
                "tag_name": tag,
                "update_available": _ver_tuple(latest) > _ver_tuple(current),
                "notes": str(d.get("notes") or d.get("body") or "")[:12000],
                "html_url": str(d.get("html_url") or ("https://github.com/%s/releases/latest" % _SELF_UPDATE_REPO)),
                "published_at": str(d.get("published_at") or ""),
                "source": "waf.kuma2.cn",
                "stale_cache": bool(d.get("stale")),
                "install_url": install_url,
                "install_sha256": install_sha,
            }
    except Exception as e:
        errors.append("更新服务连接失败（%s）" % str(e)[:120])

    if result is None:
        try:
            d = _http_get_json(_SELF_UPDATE_GH_LATEST, timeout=8)
            latest = str(d.get("tag_name") or "").strip().lstrip("vV")
            if re.fullmatch(r"\d+\.\d+\.\d+", latest):
                tag = "v" + latest
                install_url = _SELF_UPDATE_INSTALL_URL_TMPL % tag
                for a in d.get("assets") or []:
                    u = str(a.get("browser_download_url") or "") if isinstance(a, dict) else ""
                    if a.get("name") == "install.sh" and u.startswith("https://github.com/"):
                        install_url = u
                        break
                result = {
                    "ok": True,
                    "current_version": current,
                    "latest_version": latest,
                    "tag_name": tag,
                    "update_available": _ver_tuple(latest) > _ver_tuple(current),
                    "notes": str(d.get("body") or "")[:12000],
                    "html_url": str(d.get("html_url") or ("https://github.com/%s/releases/latest" % _SELF_UPDATE_REPO)),
                    "published_at": str(d.get("published_at") or ""),
                    "source": "github",
                    "stale_cache": False,
                    "install_url": install_url,
                    "install_sha256": "",
                }
        except Exception as e:
            errors.append("GitHub 备用源连接失败（%s）" % str(e)[:120])

    if result is not None:
        with _SELF_UPDATE_CACHE_LOCK:
            _SELF_UPDATE_CACHE["ts"] = time.time()
            _SELF_UPDATE_CACHE["data"] = dict(result)
        return result

    with _SELF_UPDATE_CACHE_LOCK:
        if _SELF_UPDATE_CACHE.get("data"):
            d = dict(_SELF_UPDATE_CACHE["data"])
            d["current_version"] = current
            d["stale_cache"] = True
            d["update_available"] = _ver_tuple(d.get("latest_version")) > _ver_tuple(current)
            return d
    return {"ok": False, "error": "；".join(errors) or "无法获取最新版本信息"}


def _read_self_update_status():
    try:
        with open(_SELF_UPDATE_STATUS_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _write_self_update_status(obj):
    os.makedirs(os.path.dirname(_SELF_UPDATE_STATUS_PATH), exist_ok=True)
    tmp = _SELF_UPDATE_STATUS_PATH + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, _SELF_UPDATE_STATUS_PATH)


def _read_tail_lines(path, max_chars=3500):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_chars * 3:
                f.seek(-max_chars * 3, os.SEEK_END)
            data = f.read().decode("utf-8", "replace")
        return data[-max_chars:]
    except Exception:
        return ""


def _self_update_status_snapshot():
    st = _read_self_update_status()
    installed = _read_plugin_version()
    if st.get("running"):
        pid = int(st.get("pid") or 0)
        started = float(st.get("started_at") or 0)
        age = max(0.0, time.time() - started)
        target_ver = str(st.get("target") or "").lstrip("vV")
        dead = (pid > 0 and age > 8 and not _pid_alive(pid)) or (pid <= 0 and age > 30)
        if dead:
            st["running"] = False
            if target_ver and target_ver == installed:
                st["ok"] = True
                st["recovered"] = True
                st["message"] = "已升级到 v%s（后台任务在面板重启/结束后确认完成）" % target_ver
            else:
                st["ok"] = False
                st["stale"] = True
                st["message"] = "上次升级后台进程异常退出，当前插件版本 %s；可查看日志尾部排查或重新发起升级" % installed
            st["finished_at"] = time.time()
            _write_self_update_status(st)
    st["log_tail"] = _read_tail_lines(_SELF_UPDATE_LOG_PATH, 3500)
    st["installed_version"] = installed
    return st



def _parse_rule_ids(raw):
    if isinstance(raw, str):
        tokens = [x for x in re.split(r"[,\s;]+", raw) if x]
    elif isinstance(raw, (list, tuple)):
        tokens = [str(x).strip() for x in raw]
    else:
        return None, "规则 ID 应为数组或逗号分隔文本"
    ids = []
    for t in tokens:
        if not t:
            continue
        if not re.fullmatch(r"[0-9]{1,6}", t):
            return None, "非法规则 ID：%s" % t[:20]
        nid = int(t)
        if nid <= 0 or nid >= 1000000:
            return None, "规则 ID 超出有效范围（1-999999）：%d" % nid
        if nid not in ids:
            ids.append(nid)
    return ids[:200], ""


def _valid_host_port(addr):
    m = re.fullmatch(r"(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+):([0-9]{1,5})", addr or "")
    if not m:
        return False
    port = int(m.group(2))
    return 1 <= port <= 65535


def _nginx_binary():
    for p in ("/www/server/nginx/sbin/nginx", "/usr/sbin/nginx", "/usr/local/sbin/nginx"):
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which("nginx") or ""


def _strip_mirror_markers(text):
    return re.sub(r"[ \t]*# BEGIN KWAF_MIRROR.*?# END KWAF_MIRROR[ \t]*\r?\n?", "", text, flags=re.S)


def _server_block_closing_positions(text):
    """扫描 Nginx 配置顶层 server {} 块的右花括号位置（忽略注释与引号内括号）。"""
    positions = []
    i, n = 0, len(text)
    depth = 0
    in_single = False
    in_double = False
    in_comment = False
    server_depth = None
    while i < n:
        ch = text[i]
        if in_comment:
            if ch == "\n":
                in_comment = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "#":
            in_comment = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "{":
            if depth == 0:
                # 检查该 { 前的 token 是否为 server
                prefix = text[max(0, i - 40):i]
                m = re.search(r"([a-zA-Z_]+)\s*$", prefix)
                if m and m.group(1) == "server":
                    server_depth = 1
                else:
                    server_depth = None
            depth += 1
            i += 1
            continue
        if ch == "}":
            depth -= 1
            if depth <= 0:
                depth = 0
                if server_depth is not None:
                    positions.append(i)
                    server_depth = None
            i += 1
            continue
        i += 1
    return positions


def _render_mirror_block(listen_addr):
    target = listen_addr or "127.0.0.1:18081"
    lines = [
        "    # BEGIN KWAF_MIRROR",
        "    mirror @kwaf_mirror_eval;",
        "    mirror_request_body on;",
        "    location @kwaf_mirror_eval {",
        "        internal;",
        "        proxy_pass http://%s;" % target,
        "        proxy_pass_request_body on;",
        "        proxy_set_header Host $host;",
        "        proxy_set_header X-Real-IP $remote_addr;",
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
        "        proxy_set_header X-KWAF-Mirror 1;",
        "        proxy_set_header X-KWAF-Original-URI $request_uri;",
        "    }",
        "    # END KWAF_MIRROR",
        "",
    ]
    return "\n".join(lines)


class kwaf_main(object):
    """宝塔官方插件规范类名：<plugin_name>_main"""

    def index(self, get=None):
        token = ""
        try:
            import public
            token = public.get_csrf_sess_html_token_value() or ""
        except Exception:
            token = ""
        ui_file = os.path.join(PLUGIN_DIR, "kwaf_ui.html")
        with open(ui_file, "r", encoding="utf-8") as f:
            html = f.read()
        try:
            with open(os.path.join(PLUGIN_DIR, "info.json"), "r", encoding="utf-8") as f:
                version = json.load(f).get("versions", "0.6.1")
        except Exception:
            version = "0.6.1"
        theme_json = json.dumps(_read_bt_theme(), ensure_ascii=False).replace("</", "<\\/")
        html = html.replace("__KWAF_CSRF__", token).replace("__KWAF_THEME_JSON__", theme_json)
        html = html.replace("__KWAF_VERSION__", version)
        try:
            from flask import make_response
            resp = make_response(html)
            resp.headers["Cache-Control"] = "no-cache, must-revalidate"
            return resp
        except Exception:
            return html

    def get_theme(self, get=None):
        return {"status": True, "msg": "查询成功", "theme": _read_bt_theme()}

    def get_overview(self, get=None):
        res = _call_daemon("/api/overview", "GET")
        out = _wrap(res, "查询成功")
        out["nginx_installed"] = _nginx_installed()
        csum = res.get("conflict_summary") if isinstance(res, dict) else None
        if not isinstance(csum, dict):
            csum = _official_waf_summary()
        out["conflict_summary"] = csum
        out["official_waf_present"] = _official_waf_present()
        out["official_waf_hooks_active"] = bool(csum.get("btwaf_hooks_active"))
        out["official_waf_quarantined"] = bool(csum.get("btwaf_quarantined"))
        out["bt_sites"] = len(_list_bt_sites())
        try:
            p = subprocess.run(["systemctl", "is-active", "kwafd"], capture_output=True, text=True, timeout=5)
            out["systemd_active"] = (p.stdout.strip() == "active")
        except Exception:
            out["systemd_active"] = True
        return out

    def get_screen(self, get=None):
        res = _call_daemon("/api/screen", "GET", timeout=15)
        return _wrap(res, "查询成功")

    def save_screen_features(self, get=None):
        payload = _get(get, "payload", "")
        try:
            patch = json.loads(payload) if isinstance(payload, str) else (payload or {})
        except Exception as e:
            return {"status": False, "msg": "参数解析失败：%s" % e}
        if not isinstance(patch, dict):
            return {"status": False, "msg": "参数格式错误"}
        allowed = ("auto_ban_enabled", "china_only", "block_empty_ua", "scanner_block")
        clean = {}
        for k in allowed:
            if k in patch:
                clean[k] = _to_bool(patch[k])
        if "block_countries" in patch and isinstance(patch["block_countries"], (list, tuple)):
            clean["block_countries"] = [str(x).strip().upper() for x in patch["block_countries"] if str(x).strip()][:50]
        if not clean:
            return {"status": False, "msg": "没有可更新的开关"}
        return _wrap(_call_daemon("/api/config", "POST", clean, timeout=45), "防护策略已更新")

    def get_sites(self, get=None):
        res = _call_daemon("/api/config", "GET")
        kwaf_sites = {}
        proxy_enabled = False
        default_mode = "block"
        if "sites" in res and not res.get("error"):
            kwaf_sites = res.get("sites") or {}
            proxy_enabled = bool(res.get("proxy_enabled"))
        sites = _list_bt_sites()
        for s in sites:
            cfg_s = kwaf_sites.get(s["name"])
            if cfg_s:
                s["kwaf_mode"] = cfg_s.get("mode", "off")
                s["kwaf_cfg"] = cfg_s
                s["managed_domains"] = cfg_s.get("domains", [])
            else:
                s["kwaf_mode"] = "unmanaged"
                s["kwaf_cfg"] = None
                s["managed_domains"] = []
        csum = _official_waf_summary()
        return {
            "status": True,
            "msg": "查询成功",
            "sites": sites,
            "proxy_enabled": proxy_enabled,
            "nginx_installed": _nginx_installed(),
            "vhost_dir_exists": os.path.isdir(VHOST_DIR),
            "official_waf_present": _official_waf_present(),
            "official_waf_hooks_active": bool(csum.get("btwaf_hooks_active")),
            "official_waf_quarantined": bool(csum.get("btwaf_quarantined")),
            "conflict_summary": csum,
        }

    def get_agreement(self, get=None):
        rec = _read_agreement()
        agreed = bool(rec.get("agreed") is True and rec.get("version") == AGREEMENT_VERSION)
        return {
            "status": True,
            "agreed": agreed,
            "version": AGREEMENT_VERSION,
            "agreed_at": rec.get("agreed_at", 0),
            "site_prompt_done": bool(rec.get("site_prompt_done")),
        }

    def accept_agreement(self, get=None):
        import time
        rec = _read_agreement()
        now = int(time.time())
        client_ip = ""
        try:
            from flask import request
            client_ip = str(request.remote_addr or "")[:64]
        except Exception:
            client_ip = ""
        out = {
            "agreed": True,
            "version": AGREEMENT_VERSION,
            "agreed_at": now,
            "client_ip": client_ip,
            # 每次首次同意协议后进入都会进入全站开启询问流程（已有选择则尊重原记录）
            "site_prompt_done": bool(rec.get("site_prompt_done")) if rec.get("agreed") else False,
        }
        try:
            _write_agreement(out)
        except Exception as e:
            return {"status": False, "msg": "保存协议确认状态失败：%s" % str(e)}
        return {"status": True, "msg": "已同意用户协议", "agreed": True, "agreed_at": now, "site_prompt_done": out["site_prompt_done"]}

    def dismiss_site_prompt(self, get=None):
        rec = _read_agreement()
        rec["site_prompt_done"] = True
        try:
            _write_agreement(rec)
        except Exception as e:
            return {"status": False, "msg": "保存提示状态失败：%s" % str(e)}
        return {"status": True, "site_prompt_done": True}

    def enable_all_sites(self, get=None):
        mode = str(_get(get, "mode", "block")).strip()
        if mode not in ("block", "observe"):
            mode = "block"
        names = []
        for s in _list_bt_sites():
            name = str(s.get("name") or "").strip()
            if not s.get("has_vhost"):
                continue
            if not _SAFE_NAME.match(name) or ".." in name:
                continue
            names.append(name)
        if not names:
            return {"status": False, "msg": "未检测到带独立 Nginx 配置的站点，请先在宝塔「网站」创建站点并确认使用 Nginx。"}
        res = _call_daemon("/api/sites/enable_all", "POST", {"mode": mode, "names": names}, timeout=120)
        out = _wrap(res, "已开启全部站点防护")
        if out.get("status"):
            rec = _read_agreement()
            if rec:
                rec["site_prompt_done"] = True
                try:
                    _write_agreement(rec)
                except Exception:
                    pass
        return out

    def enable_site(self, get=None):
        name = str(_get(get, "name", "")).strip()
        mode = str(_get(get, "mode", "block")).strip()
        if not _SAFE_NAME.match(name) or ".." in name:
            return {"status": False, "msg": "站点名称不合法"}
        if mode not in ("observe", "block"):
            mode = "block"
        if not os.path.isfile(os.path.join(VHOST_DIR, name + ".conf")) and _nginx_installed():
            return {"status": False, "msg": "未找到站点 Nginx 配置文件，请确认站点使用 Nginx 且已保存配置"}
        res = _call_daemon("/api/site/enable", "POST", {"name": name, "mode": mode}, timeout=60)
        return _wrap(res)

    def set_site_mode(self, get=None):
        name = str(_get(get, "name", "")).strip()
        mode = str(_get(get, "mode", "")).strip()
        if not _SAFE_NAME.match(name) or ".." in name:
            return {"status": False, "msg": "站点名称不合法"}
        if mode not in ("observe", "block", "off"):
            return {"status": False, "msg": "模式参数无效"}
        res = _call_daemon("/api/site/mode", "POST", {"name": name, "mode": mode}, timeout=60)
        return _wrap(res)

    def disable_site(self, get=None):
        name = str(_get(get, "name", "")).strip()
        if not _SAFE_NAME.match(name) or ".." in name:
            return {"status": False, "msg": "站点名称不合法"}
        res = _call_daemon("/api/site/disable", "POST", {"name": name}, timeout=60)
        return _wrap(res)

    def update_settings(self, get=None):
        patch = {}
        raw_json = str(_get(get, "payload", "")).strip()
        if raw_json:
            try:
                patch = json.loads(raw_json)
            except Exception as e:
                return {"status": False, "msg": "参数 JSON 解析失败：%s" % str(e)}
        if not isinstance(patch, dict) or not patch:
            return {"status": False, "msg": "没有需要保存的配置项"}
        allowed = {
            "web_block_status", "body_limit_bytes", "scanner_block",
            "cc_enabled", "cc_max_requests", "cc_window_sec", "cc_action",
            "cc_ban_sec", "cc_per_uri_enabled", "cc_per_uri_max",
            "brute_enabled", "brute_max_fail", "brute_window_sec", "brute_ban_sec",
            "brute_paths", "brute_status_codes", "brute_body_keywords",
            "auto_ban_enabled", "auto_ban_threshold", "auto_ban_window_sec", "auto_ban_sec",
            "china_only", "block_countries", "block_empty_ua",
            "block_cidrs", "block_uris", "allow_uris", "block_uas", "block_methods",
            "server_label", "server_lat", "server_lon",
            "trusted_proxies", "upstream_tls_insecure", "upstream_ca_file",
            "crs_paranoia_level", "crs_disabled_rules",
            "body_limit_action", "upstream_header_timeout_sec",
            "shadow_enabled", "shadow_rule_ids", "shadow_auto_promote_hours",
            "mirror_enabled", "mirror_listen", "metrics_listen",
        }
        clean = {k: v for k, v in patch.items() if k in allowed}
        if "trusted_proxies" in clean and isinstance(clean["trusted_proxies"], str):
            clean["trusted_proxies"] = [x for x in re.split(r"[,\s;]+", clean["trusted_proxies"]) if x]
        if "upstream_tls_insecure" in clean:
            clean["upstream_tls_insecure"] = _to_bool(clean["upstream_tls_insecure"])
        if "upstream_ca_file" in clean:
            clean["upstream_ca_file"] = str(clean["upstream_ca_file"]).strip()
        if "crs_paranoia_level" in clean:
            clean["crs_paranoia_level"] = _to_int(clean["crs_paranoia_level"], 1)
            if clean["crs_paranoia_level"] not in (1, 2, 3, 4):
                return {"status": False, "msg": "CRS Paranoia Level 仅支持 1-4"}
        if "crs_disabled_rules" in clean:
            raw_rules = clean["crs_disabled_rules"]
            if isinstance(raw_rules, str):
                tokens = [x for x in re.split(r"[,\s;]+", raw_rules) if x]
            elif isinstance(raw_rules, list):
                tokens = [str(x).strip() for x in raw_rules]
            else:
                return {"status": False, "msg": "crs_disabled_rules 应为规则 ID 数组或逗号分隔文本"}
            ids = []
            for t in tokens:
                if not re.fullmatch(r"[0-9]{1,6}", t):
                    return {"status": False, "msg": "非法 CRS 规则 ID：%s" % t[:20]}
                nid = int(t)
                if nid <= 0 or nid >= 1000000:
                    return {"status": False, "msg": "CRS 规则 ID 超出有效范围：%d" % nid}
                if nid not in ids:
                    ids.append(nid)
            clean["crs_disabled_rules"] = ids[:200]
        if "body_limit_action" in clean:
            clean["body_limit_action"] = str(clean["body_limit_action"]).strip()
            if clean["body_limit_action"] not in ("process_partial", "reject", "pass_log"):
                return {"status": False, "msg": "body_limit_action 仅支持 process_partial / reject / pass_log"}
        if "upstream_header_timeout_sec" in clean:
            v = _to_int(clean["upstream_header_timeout_sec"], 120)
            if v < 10 or v > 3600:
                return {"status": False, "msg": "全局回源首字节超时需在 10-3600 秒之间"}
            clean["upstream_header_timeout_sec"] = v
        for bk in ("shadow_enabled", "mirror_enabled"):
            if bk in clean:
                clean[bk] = _to_bool(clean[bk])
        if "shadow_auto_promote_hours" in clean:
            v = _to_int(clean["shadow_auto_promote_hours"], 24)
            if v < 0 or v > 720:
                return {"status": False, "msg": "影子自动转正小时数需在 0-720 之间（0 表示仅手动转正）"}
            clean["shadow_auto_promote_hours"] = v
        if "shadow_rule_ids" in clean:
            ids, err = _parse_rule_ids(clean["shadow_rule_ids"])
            if err:
                return {"status": False, "msg": err}
            clean["shadow_rule_ids"] = ids
        for lk in ("mirror_listen", "metrics_listen"):
            if lk in clean:
                lv = str(clean[lk]).strip()
                if not _valid_host_port(lv):
                    return {"status": False, "msg": "监听地址格式错误（应为 127.0.0.1:端口）：" + lv}
                if lk == "mirror_listen" and not lv.startswith("127.") and not lv.startswith("localhost:") and not lv.startswith("[::1]:"):
                    return {"status": False, "msg": "Mirror 监听地址必须为本机回环地址（如 127.0.0.1:18081）"}
                clean[lk] = lv
        if "block_countries" in clean and isinstance(clean["block_countries"], str):
            clean["block_countries"] = [s.strip().upper() for s in re.split(r"[\s,;]+", clean["block_countries"]) if s.strip()]
        if clean:
            for nk in ("auto_ban_threshold", "auto_ban_window_sec", "auto_ban_sec"):
                if nk in clean:
                    clean[nk] = _to_int(clean[nk], 60)
            for bk in ("auto_ban_enabled", "china_only", "block_empty_ua"):
                if bk in clean:
                    clean[bk] = _to_bool(clean[bk])
        if not clean:
            return {"status": False, "msg": "没有可识别的配置项"}
        res = _call_daemon("/api/config", "POST", clean, timeout=60)
        return _wrap(res, "全局策略已保存并热生效")

    def get_full_config(self, get=None):
        res = _call_daemon("/api/config", "GET")
        if "sites" not in res or res.get("error"):
            return _wrap(res, "读取配置失败")
        cfg = dict(res)
        cfg.pop("ok", None)
        return {"status": True, "msg": "查询成功", "config": cfg}

    def get_events(self, get=None):
        limit = _to_int(_get(get, "limit", 200), 200)
        limit = max(1, min(1000, limit))
        params = []
        for k in ("limit", "ip", "action", "category", "kw"):
            v = _get(get, k, "")
            if v != "" and v is not None:
                import urllib.parse
                params.append("%s=%s" % (k, urllib.parse.quote(str(v))))
        qs = ("?" + "&".join(params)) if params else ""
        res = _call_daemon("/api/events" + qs, "GET")
        return _wrap(res)

    def get_bans(self, get=None):
        return _wrap(_call_daemon("/api/bans", "GET"))

    def add_ban(self, get=None):
        ip = str(_get(get, "ip", "")).strip()
        seconds = _to_int(_get(get, "seconds", 1800), 1800)
        reason = str(_get(get, "reason", "管理员手动封禁")).strip()[:120] or "管理员手动封禁"
        res = _call_daemon("/api/bans/add", "POST", {"ip": ip, "seconds": seconds, "reason": reason})
        return _wrap(res)

    def remove_ban(self, get=None):
        ip = str(_get(get, "ip", "")).strip()
        res = _call_daemon("/api/bans/remove", "POST", {"ip": ip})
        return _wrap(res)

    def save_whitelist(self, get=None):
        raw = _get(get, "whitelist", [])
        if isinstance(raw, str):
            items = re.split(r"[\s,;]+", raw)
        elif isinstance(raw, list):
            items = raw
        else:
            items = []
        clean = []
        for x in items:
            x = str(x).strip()
            if x and x not in clean:
                clean.append(x)
        res = _call_daemon("/api/config", "POST", {"whitelist": clean}, timeout=30)
        return _wrap(res, "白名单已保存并热生效")

    def get_crip_status(self, get=None):
        return _wrap(_call_daemon("/api/cripc/status", "GET", timeout=20), "已获取 CRIPC 状态")

    def save_crip_config(self, get=None):
        raw = _get(get, "payload", "")
        try:
            patch = json.loads(raw) if isinstance(raw, str) else (raw or {})
        except Exception as e:
            return {"status": False, "msg": "参数 JSON 解析失败：%s" % e}
        if not isinstance(patch, dict) or not patch:
            return {"status": False, "msg": "没有需要保存的 CRIPC 配置项"}
        clean = {}
        for k in ("enabled", "profile", "categories", "feed_url", "sync_interval_sec", "pubkey_hex"):
            if k in patch:
                clean[k] = patch[k]
        if "enabled" in clean:
            clean["enabled"] = _to_bool(clean["enabled"])
        if "profile" in clean:
            clean["profile"] = str(clean["profile"]).strip()
            if clean["profile"] not in ("balanced", "strict", "observe"):
                return {"status": False, "msg": "CRIPC 档位仅支持 balanced / strict / observe"}
        if "categories" in clean:
            if isinstance(clean["categories"], str):
                items = [x.strip() for x in re.split(r"[,\s]+", clean["categories"]) if x.strip()]
            elif isinstance(clean["categories"], list):
                items = [str(x).strip() for x in clean["categories"]]
            else:
                return {"status": False, "msg": "categories 应为数组"}
            valid = ("webattack", "c2", "drop-cidr", "scanner", "tor-exit")
            clean["categories"] = [x for x in dict.fromkeys(items) if x in valid]
        if "sync_interval_sec" in clean:
            clean["sync_interval_sec"] = max(60, min(86400, _to_int(clean["sync_interval_sec"], 90)))
        if "feed_url" in clean:
            clean["feed_url"] = str(clean["feed_url"]).strip()
            if not (clean["feed_url"].startswith("https://") or clean["feed_url"].startswith("http://")):
                return {"status": False, "msg": "情报源地址需以 https:// 或 http:// 开头"}
        return _wrap(_call_daemon("/api/cripc/config", "POST", clean, timeout=60), "CRIPC 配置已保存并热生效")

    def get_crip_report_status(self, get=None):
        remote = _to_bool(_get(get, "remote", False))
        qs = "?remote=1" if remote else ""
        return _wrap(_call_daemon("/api/cripc/report/status" + qs, "GET", timeout=20), "已获取社区共享计划状态")

    def save_crip_report_config(self, get=None):
        raw = _get(get, "payload", "")
        try:
            patch = json.loads(raw) if isinstance(raw, str) else (raw or {})
        except Exception as e:
            return {"status": False, "msg": "参数 JSON 解析失败：%s" % e}
        if not isinstance(patch, dict) or not patch:
            return {"status": False, "msg": "没有需要保存的社区共享计划配置项"}
        clean = {}
        if "report_enabled" in patch:
            clean["report_enabled"] = _to_bool(patch["report_enabled"])
        if "report_url" in patch:
            u = str(patch["report_url"]).strip().rstrip("/")
            if not (u.startswith("https://") or u.startswith("http://")):
                return {"status": False, "msg": "上报地址需以 https:// 或 http:// 开头"}
            clean["report_url"] = u
        if "report_interval_sec" in patch:
            iv = _to_int(patch["report_interval_sec"], 120)
            if iv < 60 or iv > 3600:
                return {"status": False, "msg": "上报间隔需在 60 ~ 3600 秒之间"}
            clean["report_interval_sec"] = iv
        return _wrap(_call_daemon("/api/cripc/report/config", "POST", clean, timeout=60), "社区共享计划设置已热生效")

    def revoke_crip_report(self, get=None):
        disable = _to_bool(_get(get, "disable", True))
        return _wrap(_call_daemon("/api/cripc/report/revoke", "POST", {"disable": disable}, timeout=30), "已退出并撤销上报贡献")

    def sync_crip(self, get=None):
        return _wrap(_call_daemon("/api/cripc/sync", "POST", {}, timeout=160), "CRIPC 情报同步完成")

    def lookup_crip(self, get=None):
        ip = str(_get(get, "ip", "")).strip()
        if not ip:
            return {"status": False, "msg": "请输入要查询的 IP 地址"}
        return _wrap(_call_daemon("/api/cripc/lookup?ip=" + urllib.parse.quote(ip), "GET", timeout=15), "查询完成")

    def whitelist_crip_ip(self, get=None):
        ip = str(_get(get, "ip", "")).strip()
        if not ip:
            return {"status": False, "msg": "缺少要加白的 IP 地址"}
        return _wrap(_call_daemon("/api/cripc/whitelist", "POST", {"ip": ip}, timeout=30), "已加入白名单")

    def save_acl_config(self, get=None):
        payload = _get(get, "payload", "")
        try:
            patch = json.loads(payload) if isinstance(payload, str) else (payload or {})
        except Exception as e:
            return {"status": False, "msg": "参数 JSON 解析失败：%s" % e}
        if not isinstance(patch, dict):
            return {"status": False, "msg": "参数格式错误"}
        clean = {}
        for key in ("block_cidrs", "block_uris", "allow_uris", "block_uas", "block_methods"):
            if key not in patch:
                continue
            raw = patch[key]
            if isinstance(raw, str):
                items = re.split(r"[\n\r,;]+", raw) if key in ("block_uas", "block_uris", "allow_uris") else re.split(r"[\s,;]+", raw)
            elif isinstance(raw, (list, tuple)):
                items = raw
            else:
                items = []
            vals = []
            for x in items:
                s = str(x).strip()
                if key == "block_methods":
                    s = s.upper()
                if s and s not in vals:
                    vals.append(s[:200])
            clean[key] = vals[:500]
        if not clean:
            return {"status": False, "msg": "没有需要更新的访问控制配置"}
        return _wrap(_call_daemon("/api/config", "POST", clean, timeout=45), "访问控制策略已保存并热生效")

    def batch_ban(self, get=None):
        ips = _get(get, "ips", "")
        seconds = _to_int(_get(get, "seconds", 3600), 3600)
        reason = str(_get(get, "reason", "批量封禁")).strip()[:120] or "批量封禁"
        if isinstance(ips, list):
            ip_list = ips
        else:
            ip_list = [s for s in re.split(r"[\s,;]+", str(ips)) if s]
        if not ip_list:
            return {"status": False, "msg": "未提供要封禁的 IP"}
        res = _call_daemon("/api/bans/batch_add", "POST", {"ips": ip_list, "seconds": seconds, "reason": reason}, timeout=60)
        return _wrap(res)

    def batch_unban(self, get=None):
        ips = _get(get, "ips", "")
        if isinstance(ips, list):
            ip_list = ips
        else:
            ip_list = [s for s in re.split(r"[\s,;]+", str(ips)) if s]
        if not ip_list:
            return {"status": False, "msg": "未提供要解封的 IP"}
        return _wrap(_call_daemon("/api/bans/batch_remove", "POST", {"ips": ip_list}, timeout=30))

    def clear_bans(self, get=None):
        mode = str(_get(get, "mode", "auto")).strip()
        if mode not in ("auto", "all"):
            mode = "auto"
        return _wrap(_call_daemon("/api/bans/clear", "POST", {"mode": mode}, timeout=30))

    def simulate_request(self, get=None):
        body = {
            "method": str(_get(get, "method", "GET"))[:16],
            "uri": str(_get(get, "uri", "/"))[:1000],
            "host": str(_get(get, "host", "simulator.local"))[:200],
            "ua": str(_get(get, "ua", "Mozilla/5.0"))[:300],
            "body": str(_get(get, "body", ""))[:65536],
            "ip": str(_get(get, "ip", ""))[:64],
        }
        return _wrap(_call_daemon("/api/rules/simulate", "POST", body, timeout=30))

    def get_rules(self, get=None):
        return _wrap(_call_daemon("/api/rules", "GET"))

    def test_rule(self, get=None):
        rule = str(_get(get, "rule", ""))
        action = str(_get(get, "action", "block"))
        res = _call_daemon("/api/rules/test", "POST", {"rule": rule, "action": action}, timeout=45)
        out = _wrap(res, "规则语法编译通过")
        out["valid"] = bool(res.get("ok"))
        return out

    def save_virtual_patch(self, get=None):
        raw = _get(get, "patch", "")
        try:
            patch = json.loads(raw) if isinstance(raw, str) else raw
        except Exception as e:
            return {"status": False, "msg": "规则数据解析失败：%s" % str(e)}
        if not isinstance(patch, dict):
            return {"status": False, "msg": "规则数据格式错误"}
        patch["id"] = _to_int(patch.get("id", 0), 0)
        patch["enabled"] = _to_bool(patch.get("enabled", True))
        if patch.get("skip_precheck_once"):
            patch["skip_precheck_once"] = True
        res = _call_daemon("/api/rules/save", "POST", patch, timeout=60)
        return _wrap(res)

    def delete_virtual_patch(self, get=None):
        rid = _to_int(_get(get, "id", 0), 0)
        if rid <= 0:
            return {"status": False, "msg": "规则 ID 无效"}
        res = _call_daemon("/api/rules/delete", "POST", {"id": rid}, timeout=45)
        return _wrap(res)

    def emergency_stop(self, get=None):
        clear_bans = _to_bool(_get(get, "clear_bans", False))
        res = _call_daemon("/api/protection/disable_all", "POST", {"clear_bans": clear_bans}, timeout=60)
        return _wrap(res)

    def get_conflict_summary(self, get=None):
        res = _call_daemon("/api/conflicts/summary", "GET", timeout=10)
        out = _wrap(res, "查询成功")
        if out.get("status") and isinstance(out.get("summary"), dict):
            out["summary"]["official_waf_present"] = _official_waf_present()
        return out

    def get_conflicts(self, get=None):
        deep = _to_bool(_get(get, "deep", False))
        if deep:
            res = _call_daemon("/api/conflicts/scan", "POST", {"deep": True}, timeout=90)
        else:
            res = _call_daemon("/api/conflicts/scan", "GET", timeout=30)
        if isinstance(res, dict) and not res.get("ok") and not os.path.exists(SOCKET_PATH):
            # 守护进程未运行时降级为只读离线扫描
            cli = _run_offline_conflict_cli("--conflict-scan", None, ["--deep"] if deep else [], timeout=60)
            if isinstance(cli, dict) and cli.get("items") is not None:
                cli["ok"] = True
                return _wrap(cli, "离线只读扫描完成（KWAF 服务未运行）")
        return _wrap(res, "冲突检测扫描完成")

    def quarantine_btwaf(self, get=None):
        confirm = str(_get(get, "confirm", "")).strip()
        if confirm != "确认隔离":
            return {"status": False, "msg": "确认口令不正确：实验性隔离必须输入「确认隔离」，未做任何修改"}
        include_total = _to_bool(_get(get, "include_total", False))
        res = _call_daemon(
            "/api/conflicts/quarantine", "POST",
            {"target": "btwaf", "confirm": confirm, "include_total": include_total},
            timeout=120,
        )
        return _wrap(res, "官方 WAF 钩子隔离完成")

    def restore_btwaf(self, get=None):
        confirm = str(_get(get, "confirm", "")).strip()
        if confirm != "确认恢复":
            return {"status": False, "msg": "确认口令不正确：恢复操作必须输入「确认恢复」，未做任何修改"}
        reason = str(_get(get, "reason", "manual")).strip() or "manual"
        res = _call_daemon("/api/conflicts/restore", "POST", {"confirm": confirm, "reason": reason}, timeout=120)
        return _wrap(res, "官方 WAF 恢复完成")

    def uninstall_kwaf(self, get=None):
        confirm = str(_get(get, "confirm", "")).strip()
        if confirm != "确认卸载":
            return {"status": False, "msg": "确认口令不正确，已取消卸载"}
        restore_conflicts = _to_bool(_get(get, "restore_conflicts", True))

        # 第一步：先交还 80/443 端口并恢复 KWAF 接管前的 Nginx 配置（失败则中止卸载）
        res = _call_daemon("/api/protection/disable_all", "POST", {"clear_bans": True}, timeout=60)
        if not isinstance(res, dict) or not res.get("ok") or not res.get("proxy_stopped"):
            detail = ""
            if isinstance(res, dict):
                detail = str(res.get("error") or res.get("msg") or res)[:200]
            else:
                detail = str(res)[:200]
            return {"status": False, "msg": "卸载已中止：未能安全交还 80/443 端口并恢复 Nginx 原配置（%s）。KWAF 保持运行。" % detail}

        # 第二步：按用户选择恢复官方 WAF 隔离钩子。必须在后台 rm -rf /www/server/kwaf 之前完成。
        conflict_note = ""
        if restore_conflicts:
            rres = _call_daemon(
                "/api/conflicts/restore", "POST",
                {"confirm": "确认恢复", "reason": "uninstall"},
                timeout=120,
            )
            if not isinstance(rres, dict) or "ok" not in rres or (not rres.get("ok") and "未运行" in str(rres.get("error", ""))):
                rres = _run_offline_conflict_cli("--conflict-restore", "确认恢复", ["--reason", "uninstall"], timeout=120)
            if not isinstance(rres, dict) or not rres.get("ok"):
                rerr = (rres or {}).get("error", "未知错误") if isinstance(rres, dict) else str(rres)
                return {
                    "status": False,
                    "msg": "卸载已中止：官方 WAF 隔离钩子恢复未完成，已保留 KWAF 文件与隔离备份供您处理后重试。\n原因：%s\n您也可以先在终端手动执行独立恢复脚本（位于 /www/server/kwaf/backups/conflicts/*/manual_restore.sh），或重新执行卸载（取消勾选恢复）。" % rerr,
                }
            conflict_note = rres.get("msg") or "官方 WAF 隔离配置已核对/恢复。"
        else:
            # 用户选择不恢复：先把仍处于隔离状态的备份转存到 /root，避免删除 /www/server/kwaf 时丢失恢复能力
            active_ptr = "/www/server/kwaf/backups/conflicts/active.json"
            if os.path.isfile(active_ptr):
                import time as _time
                dst_dir = "/root/kwaf_conflict_backups_" + _time.strftime("%Y%m%d_%H%M%S")
                try:
                    shutil.copytree("/www/server/kwaf/backups/conflicts", dst_dir)
                    with open(os.path.join(dst_dir, "请先读我.txt"), "w", encoding="utf-8") as rf:
                        rf.write(
                            "您在卸载 KWAF 时选择了不自动恢复已隔离的官方 WAF。\n"
                            "此目录保存了完整的隔离清单与备份文件。\n\n"
                            "如需事后手动恢复，任选其一：\n"
                            "1. 进入任一备份子目录执行：bash manual_restore.sh\n"
                            "2. 参考各子目录中的「恢复说明.txt」与 manifest.json 手工还原。\n"
                        )
                    conflict_note = "已按您的选择跳过自动恢复，隔离备份已完整转存至 %s（内含独立恢复脚本 manual_restore.sh）。" % dst_dir
                except Exception as e:
                    return {
                        "status": False,
                        "msg": "卸载已中止：备份转存到 /root 失败（%s）。为避免误删官方 WAF 恢复备份，未执行文件清理；可改选「卸载时恢复官方 WAF」重试。" % str(e),
                    }

        script = """#!/bin/bash
sleep 3
systemctl disable --now kwaf-watchdog.timer >/dev/null 2>&1 || true
systemctl stop kwaf-watchdog.timer kwaf-watchdog.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/kwaf-watchdog.service /etc/systemd/system/kwaf-watchdog.timer /etc/cron.d/kwaf-watchdog
systemctl stop kwafd.service 2>/dev/null || true
systemctl disable kwafd.service 2>/dev/null || true
if [ -f /www/server/kwaf/kwaf_menu.py ]; then
    python3 /www/server/kwaf/kwaf_menu.py restore >/tmp/kwaf_menu_restore.log 2>&1 || true
fi
rm -f /etc/systemd/system/kwafd.service
systemctl daemon-reload 2>/dev/null || true
rm -rf /www/server/panel/plugin/kwaf
rm -rf /www/server/kwaf
rm -rf /run/kwaf
rm -f /www/server/panel/vhost/nginx/00-kwaf-realip.conf
rm -f /usr/bin/kwaf
NGINX_BIN="/www/server/nginx/sbin/nginx"
if [ -x "$NGINX_BIN" ]; then
    if "$NGINX_BIN" -t 2>/dev/null; then
        "$NGINX_BIN" -s reload 2>/dev/null || true
    fi
fi
echo "done $(date '+%F %T')" > /tmp/kwaf_uninstall.done
rm -f /tmp/kwaf_uninstall_clean.sh
"""
        path = "/tmp/kwaf_uninstall_clean.sh"
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(script)
            os.chmod(path, 0o700)
            logf = open("/tmp/kwaf_uninstall.log", "w")
            subprocess.Popen(["bash", path], stdout=logf, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
        except Exception as e:
            return {"status": False, "msg": "端口与 Nginx 原配置已恢复，但启动卸载清理脚本失败：%s（可手动执行 uninstall.sh 完成文件清理）" % str(e)}

        return {"status": True, "msg": "已开始卸载：80/443 端口与 Nginx 原配置已恢复，正在后台清理 KWAF 服务、菜单与文件。" + (("\n" + conflict_note) if conflict_note else "")}

    def reconcile_ports(self, get=None):
        res = _call_daemon("/api/nginx/reconcile", "POST", {}, timeout=60)
        return _wrap(res)

    def service_control(self, get=None):
        action = str(_get(get, "action", "")).strip()
        if action not in ("start", "stop", "restart"):
            return {"status": False, "msg": "只允许 start / stop / restart 操作"}
        try:
            p = subprocess.run(["systemctl", action, "kwafd"], capture_output=True, text=True, timeout=45)
            if p.returncode != 0:
                return {"status": False, "msg": "systemctl 执行失败：%s" % (p.stderr or p.stdout).strip()[:300]}
        except Exception as e:
            return {"status": False, "msg": "服务控制异常：%s" % str(e)}
        import time
        time.sleep(2)
        if action in ("start", "restart"):
            h = _call_daemon("/api/health", "GET")
            if not h.get("ok"):
                return {"status": False, "msg": "服务已重启，但健康检查尚未就绪：%s" % h.get("error", "")}
        return {"status": True, "msg": "KWAF 服务 %s 成功" % {"start": "启动", "stop": "停止", "restart": "重启"}[action]}

    # ==================== 菜单集成自愈与 CRS 在线更新接口（26.0.0） ====================

    def get_menu_integration(self, get=None):
        script = _menu_script_path()
        if not script:
            return {"status": False, "msg": "未找到 kwaf_menu.py 菜单集成脚本"}
        try:
            p = subprocess.run([sys.executable, script, "status"], capture_output=True, text=True, timeout=15)
            st = json.loads((p.stdout or "").strip() or "{}")
        except Exception as e:
            return {"status": False, "msg": "读取菜单集成状态失败：%s" % str(e)[:160]}
        selfheal = os.path.isfile(_MENU_FLAG_PATH)
        return {"status": True, "msg": "查询成功", "menu_status": st, "selfheal_enabled": selfheal}

    def repair_menu(self, get=None):
        script = _menu_script_path()
        if not script:
            return {"status": False, "msg": "未找到 kwaf_menu.py 菜单集成脚本，请重新执行插件安装脚本"}
        dst = os.path.join(_KWAF_HOME, "kwaf_menu.py")
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.abspath(script) != os.path.abspath(dst):
                shutil.copy2(script, dst)
            script = dst
        except Exception:
            pass
        log_path = "/tmp/kwaf_menu_repair.log"
        try:
            logf = open(log_path, "ab")
            try:
                subprocess.Popen([sys.executable, script, "apply"], stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
            finally:
                logf.close()
        except Exception as e:
            return {"status": False, "msg": "启动菜单修复任务失败：%s" % str(e)[:160]}
        return {"status": True, "msg": "已在后台执行菜单重注入并开启自愈保护；仅当服务端路由或菜单模板实际变化时才重启面板，完成后刷新页面即可"}

    def update_crs_rules(self, get=None):
        raw_ver = str(_get(get, "version", "")).strip()
        if raw_ver in ("", "latest", "auto"):
            version_arg = "auto"
            target_label = "latest"
        elif re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", raw_ver):
            version_arg = raw_ver
            target_label = raw_ver
        else:
            return {"status": False, "msg": "CRS 版本号格式不正确（应为 x.y.z，如 4.18.0；或留空 / latest 表示最新正式版）"}

        st = _read_crs_status()
        if st.get("running"):
            pid = int(st.get("pid") or 0)
            if pid > 0 and _pid_alive(pid):
                return {"status": False, "msg": "已有 CRS 更新任务正在后台执行，请勿重复提交", "update": st}
            if pid <= 0 and time.time() - float(st.get("started_at") or 0) < 20:
                return {"status": False, "msg": "CRS 更新任务刚启动，请勿重复提交", "update": st}

        script_dir = os.path.join(_KWAF_HOME, "scripts")
        crs_script = os.path.join(script_dir, "crs_update.sh")
        if not os.path.isfile(crs_script):
            crs_script = os.path.join(PLUGIN_DIR, "scripts", "crs_update.sh")
        runner_py = os.path.join(os.path.dirname(crs_script), "crs_update_runner.py")
        if not os.path.isfile(runner_py):
            runner_py = os.path.join(PLUGIN_DIR, "scripts", "crs_update_runner.py")
        if not os.path.isfile(crs_script) or not os.path.isfile(runner_py):
            return {"status": False, "msg": "CRS 更新脚本或后台执行器缺失，请重新安装/升级 KWAF 插件"}

        os.makedirs(os.path.dirname(_CRS_STATUS_PATH), exist_ok=True)
        initial = {"running": True, "pid": 0, "target": target_label, "started_at": time.time()}
        _write_crs_status(initial)
        try:
            logf = open(_CRS_LOG_PATH, "a", encoding="utf-8")
            try:
                proc = subprocess.Popen([sys.executable, runner_py, crs_script, version_arg],
                                        stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                                        start_new_session=True, close_fds=True)
            finally:
                logf.close()
        except Exception as e:
            _write_crs_status({"running": False, "ok": False, "target": target_label, "message": "启动 CRS 更新后台进程失败：%s" % str(e)[:200]})
            return {"status": False, "msg": "启动 CRS 更新后台进程失败：%s" % str(e)[:200]}

        _write_crs_status({"running": True, "pid": proc.pid, "target": target_label, "started_at": time.time()})
        return {"status": True, "msg": "已启动 CRS 在线更新（目标 %s），后台将自动下载、回放预检并热加载；失败自动回滚" % target_label, "pid": proc.pid, "target": target_label}

    def get_crs_update_status(self, get=None):
        st = _read_crs_status()
        if st.get("running"):
            pid = int(st.get("pid") or 0)
            stale = (pid > 0 and not _pid_alive(pid)) or (pid <= 0 and time.time() - float(st.get("started_at") or 0) > 20)
            if stale:
                st["running"] = False
                st["ok"] = False
                st["stale"] = True
                st["message"] = "上次 CRS 更新后台进程异常退出，结果未确认；当前线上规则未受影响或已被脚本自动回滚"
                _write_crs_status(st)
        h = _call_daemon("/api/health", "GET", timeout=6) or {}
        return {
            "status": True,
            "msg": "查询成功",
            "update": st,
            "crs_version": h.get("crs_version", ""),
            "crs_files": h.get("crs_files", 0),
        }

    # ==================== 在线检查与一键升级（对接 waf.kuma2.cn 更新服务） ====================
    def check_plugin_update(self, get=None):
        force = _to_bool(_get(get, "force", False))
        cur = _read_plugin_version()
        info = _fetch_update_info(cur, force=force)
        task = _self_update_status_snapshot()
        if not info.get("ok"):
            return {
                "status": False,
                "msg": info.get("error") or "检查更新失败，请稍后重试",
                "current_version": cur,
                "task": task,
            }
        return {
            "status": True,
            "msg": "发现新版本 v%s" % info["latest_version"] if info.get("update_available") else "当前已是最新版本",
            "current_version": cur,
            "latest_version": info.get("latest_version", ""),
            "tag_name": info.get("tag_name", ""),
            "update_available": bool(info.get("update_available")),
            "notes": info.get("notes", ""),
            "html_url": info.get("html_url", ""),
            "published_at": info.get("published_at", ""),
            "source": info.get("source", ""),
            "stale_cache": bool(info.get("stale_cache")),
            "install_sha256": info.get("install_sha256", ""),
            "task": task,
        }

    def start_plugin_self_update(self, get=None):
        cur = _read_plugin_version()
        raw_tag = str(_get(get, "tag", "") or "").strip()
        if raw_tag:
            if not re.fullmatch(r"v?\d+\.\d+\.\d+", raw_tag):
                return {"status": False, "msg": "目标版本号格式不正确（应为 vX.Y.Z 或 X.Y.Z）"}
            tag = "v" + raw_tag.lstrip("vV")
        else:
            latest_info = _fetch_update_info(cur, force=True)
            if not latest_info.get("ok"):
                return {"status": False, "msg": latest_info.get("error") or "无法获取最新版本号"}
            tag = latest_info.get("tag_name") or ""
            if not tag:
                return {"status": False, "msg": "未获取到可升级的版本标签"}

        target_ver = tag.lstrip("vV")
        if _ver_tuple(target_ver) < _ver_tuple(cur):
            return {"status": False, "msg": "目标版本 %s 低于当前版本 %s，已阻止降级安装" % (tag, cur)}

        st = _self_update_status_snapshot()
        if st.get("running"):
            return {"status": False, "msg": "已有 KWAF 升级任务正在后台执行，请勿重复提交", "update": st}

        crs_st = _read_crs_status()
        if crs_st.get("running"):
            pid = int(crs_st.get("pid") or 0)
            age = time.time() - float(crs_st.get("started_at") or 0)
            if (pid > 0 and _pid_alive(pid)) or (pid <= 0 and age < 20):
                return {"status": False, "msg": "CRS 规则库正在后台更新，请等待 CRS 更新完成后再升级 KWAF"}

        gh_proxy = str(_get(get, "gh_proxy", "") or "").strip().rstrip("/")
        if gh_proxy and not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::\d{1,5})?", gh_proxy):
            return {"status": False, "msg": "加速前缀格式不正确，应为 https:// 开头的域名（如 https://ghfast.top）"}

        runner_py = os.path.join(PLUGIN_DIR, "scripts", "self_update_runner.py")
        if not os.path.isfile(runner_py):
            alt = os.path.join(_KWAF_HOME, "scripts", "self_update_runner.py")
            if os.path.isfile(alt):
                runner_py = alt
        if not os.path.isfile(runner_py):
            return {"status": False, "msg": "升级后台执行器 self_update_runner.py 缺失，请重新安装插件"}

        expected_sha = ""
        with _SELF_UPDATE_CACHE_LOCK:
            cached = _SELF_UPDATE_CACHE.get("data") or {}
            if cached.get("tag_name") == tag and cached.get("install_sha256"):
                expected_sha = str(cached["install_sha256"])

        os.makedirs(os.path.dirname(_SELF_UPDATE_LOG_PATH), exist_ok=True)
        started = time.time()
        initial = {
            "running": True, "pid": 0, "target": tag, "from_version": cur,
            "phase": "prepare", "started_at": started,
            "message": "正在启动升级到 %s 的后台任务..." % tag,
        }
        _write_self_update_status(initial)

        env = dict(os.environ)
        if gh_proxy:
            env["GH_PROXY"] = gh_proxy

        try:
            logf = open(_SELF_UPDATE_LOG_PATH, "w", encoding="utf-8")
            try:
                proc = subprocess.Popen(
                    [sys.executable, runner_py, tag] + ([expected_sha] if expected_sha else []),
                    stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                    start_new_session=True, close_fds=True, env=env,
                )
            finally:
                logf.close()
        except Exception as e:
            msg = "启动升级后台进程失败：%s" % str(e)[:200]
            _write_self_update_status({"running": False, "ok": False, "target": tag, "started_at": started, "finished_at": time.time(), "message": msg})
            return {"status": False, "msg": msg}

        running_st = {
            "running": True, "pid": proc.pid, "target": tag, "from_version": cur,
            "phase": "prepare", "started_at": started,
            "message": "正在后台升级到 %s..." % tag,
        }
        _write_self_update_status(running_st)
        return {
            "status": True,
            "msg": "已启动后台升级（目标 %s），将保留现有配置、CRS 规则与站点防护模式；请勿重复点击" % tag,
            "pid": proc.pid,
            "target": tag,
        }

    def get_plugin_self_update_status(self, get=None):
        return {
            "status": True,
            "msg": "查询成功",
            "update": _self_update_status_snapshot(),
        }

    # ==================== 高级防护与规则包模块接口 ====================

    _ADV_ALLOWED_KEYS = {
        "rollout_disabled", "rollout_monitor_sec", "rollout_error_rate_pct", "rollout_canary_percent",
        "upload_scan_enabled", "upload_scan_block",
        "response_guard_enabled", "response_guard_block",
        "param_profile_enabled", "param_profile_block", "param_profile_min_samples",
        "param_profile_warmup_sec", "param_profile_strict_new_params",
        "honeypot_enabled", "honeypot_ban_sec", "honeypot_tarpit",
        "bot_guard_enabled", "bot_guard_mode", "bot_guard_difficulty",
        "bot_guard_block_bad_tls", "bot_guard_cc_threshold",
        "cf_only_edge", "cf_auto_sync",
        "cluster_enabled", "cluster_listen", "cluster_token", "cluster_node_name",
        "cluster_sync_sec", "cluster_peers",
        "license_key", "pack_vendor_pubkey",  # license_key 用于解开 v0.6.0 历史 KWPK1 加密规则包
        "update_precheck_disabled", "update_precheck_max_fp_pct", "spider_whitelist_disabled",
    }
    _ADV_BOOL_KEYS = {
        "rollout_disabled", "upload_scan_enabled", "upload_scan_block",
        "response_guard_enabled", "response_guard_block",
        "param_profile_enabled", "param_profile_block", "param_profile_strict_new_params",
        "honeypot_enabled", "honeypot_tarpit", "bot_guard_enabled",
        "bot_guard_block_bad_tls", "cf_only_edge", "cf_auto_sync",
        "cluster_enabled", "update_precheck_disabled", "spider_whitelist_disabled",
    }
    _ADV_INT_KEYS = {
        "rollout_monitor_sec": (10, 3600),
        "rollout_canary_percent": (1, 100),
        "param_profile_min_samples": (10, 1000000),
        "param_profile_warmup_sec": (0, 86400 * 30),
        "honeypot_ban_sec": (60, 86400 * 30),
        "bot_guard_difficulty": (2, 6),
        "bot_guard_cc_threshold": (5, 100),
        "cluster_sync_sec": (10, 86400),
    }

    def _read_advanced_cfg(self):
        cfg = _call_daemon("/api/config", "GET")
        if not isinstance(cfg, dict) or cfg.get("error") or "sites" not in cfg:
            return None
        adv = cfg.get("advanced")
        return dict(adv) if isinstance(adv, dict) else {}

    def get_advanced_config(self, get=None):
        adv = self._read_advanced_cfg()
        if adv is None:
            return {"status": False, "msg": "读取高级配置失败（KWAF 核心服务未运行或版本过旧）"}
        # 不在前端明文展示密钥与令牌内容，仅告知是否已设置
        pub = dict(adv)
        pub["license_key_set"] = bool(adv.get("license_key"))
        pub["cluster_token_set"] = bool(adv.get("cluster_token"))
        pub["pack_vendor_pubkey_set"] = bool(adv.get("pack_vendor_pubkey"))
        pub_peers = []
        for p in (adv.get("cluster_peers") or []):
            if isinstance(p, dict):
                item = {k: v for k, v in p.items() if k != "token"}
                item["has_token"] = bool(p.get("token"))
                pub_peers.append(item)
        pub["cluster_peers"] = pub_peers
        pub.pop("license_key", None)
        pub.pop("cluster_token", None)
        return {"status": True, "msg": "查询成功", "advanced": pub}

    def save_advanced_config(self, get=None):
        raw = str(_get(get, "payload", "")).strip()
        if not raw:
            return {"status": False, "msg": "缺少配置内容"}
        try:
            patch = json.loads(raw)
        except Exception as e:
            return {"status": False, "msg": "配置 JSON 解析失败：" + str(e)}
        if not isinstance(patch, dict) or not patch:
            return {"status": False, "msg": "没有可保存的配置项"}
        unknown = [k for k in patch if k not in self._ADV_ALLOWED_KEYS]
        if unknown:
            return {"status": False, "msg": "包含不允许修改的高级配置字段：" + ",".join(unknown[:5])}
        clean = {}
        for k, v in patch.items():
            if k in self._ADV_BOOL_KEYS:
                clean[k] = _to_bool(v)
            elif k in self._ADV_INT_KEYS:
                lo, hi = self._ADV_INT_KEYS[k]
                n = _to_int(v, lo)
                if n < lo or n > hi:
                    return {"status": False, "msg": "字段 %s 超出允许范围（%d-%d）" % (k, lo, hi)}
                clean[k] = n
            elif k in ("rollout_error_rate_pct", "update_precheck_max_fp_pct"):
                lo_f, hi_f = (0.1, 50) if k == "update_precheck_max_fp_pct" else (1, 100)
                try:
                    fv = float(v)
                except Exception:
                    return {"status": False, "msg": "百分比阈值必须为数字"}
                if fv < lo_f or fv > hi_f:
                    return {"status": False, "msg": "字段 %s 需在 %s-%s 之间" % (k, lo_f, hi_f)}
                clean[k] = fv
            elif k in ("license_key", "cluster_token"):
                sv = str(v).strip()
                if sv:
                    if len(sv) < 8 and k == "license_key":
                        return {"status": False, "msg": "License Key 长度至少 8 位（留空表示不修改原密钥）"}
                    clean[k] = sv
            else:
                clean[k] = str(v).strip() if k != "cluster_peers" else v
        if clean.get("bot_guard_mode") not in (None, "challenge", "observe"):
            return {"status": False, "msg": "bot_guard_mode 仅支持 challenge 或 observe"}

        merged = self._read_advanced_cfg()
        if merged is None:
            return {"status": False, "msg": "读取现有高级配置失败，未执行保存"}
        merged.update(clean)
        key_changed = bool(clean.get("license_key") or clean.get("pack_vendor_pubkey"))
        res = _call_daemon("/api/config", "POST", {"advanced": merged}, timeout=60)
        wrapped = _wrap(res, "高级防护策略已保存并热生效")
        if wrapped["status"] and key_changed:
            pr = _call_daemon("/api/packs/reload", "POST", {}, timeout=60)
            wrapped["pack_reload"] = _wrap(pr, "规则包已按新公钥/解密密钥重新加载")
        return wrapped

    def get_rollout_status(self, get=None):
        return _wrap(_call_daemon("/api/rollout/status", "GET", timeout=15))

    def ack_rollout(self, get=None):
        return _wrap(_call_daemon("/api/rollout/ack", "POST", {}, timeout=15), "已确认变更稳定")

    def rollback_snapshot(self, get=None):
        sid = str(_get(get, "id", "")).strip()
        if not sid or len(sid) > 80 or not re.fullmatch(r"[a-zA-Z0-9._-]+", sid):
            return {"status": False, "msg": "快照 ID 不合法"}
        res = _call_daemon("/api/rollout/rollback", "POST", {"id": sid}, timeout=120)
        return _wrap(res, "已回滚到指定快照")

    def get_patch_samples(self, get=None):
        return _wrap(_call_daemon("/api/patch_factory/samples", "GET", timeout=15))

    def generate_factory_patch(self, get=None):
        payload = {}
        si = str(_get(get, "sample_index", "")).strip()
        if si != "":
            idx = _to_int(si, -1)
            if idx < 0 or idx > 99999:
                return {"status": False, "msg": "样本索引不合法"}
            payload["sample_index"] = idx
        for k in ("uri", "method", "host", "body", "custom_pattern"):
            v = str(_get(get, k, "") or "")
            if len(v) > 16384:
                return {"status": False, "msg": "字段 %s 内容过长" % k}
            if v:
                payload[k] = v
        if "sample_index" not in payload and not payload.get("uri"):
            return {"status": False, "msg": "请选择历史攻击样本或填写攻击 URI"}
        return _wrap(_call_daemon("/api/patch_factory/generate", "POST", payload, timeout=90), "候选补丁已生成并通过自检")

    def deploy_factory_patch(self, get=None):
        rule = str(_get(get, "rule", "")).strip()
        if not rule or len(rule) > 16384:
            return {"status": False, "msg": "规则内容为空或过长"}
        mode = str(_get(get, "mode", "shadow")).strip()
        if mode not in ("shadow", "block"):
            return {"status": False, "msg": "部署模式仅支持 shadow（影子观察）或 block（正式拦截）"}
        severity = str(_get(get, "severity", "high")).strip()
        if severity not in ("low", "medium", "high", "critical"):
            severity = "high"
        payload = {
            "name": str(_get(get, "name", "")).strip()[:120],
            "rule": rule, "mode": mode, "severity": severity,
        }
        return _wrap(_call_daemon("/api/patch_factory/deploy", "POST", payload, timeout=90), "虚拟补丁已下发并热生效")

    def promote_factory_patch(self, get=None):
        pid = _to_int(_get(get, "id", 0), 0)
        if pid <= 0:
            return {"status": False, "msg": "补丁 ID 不合法"}
        block = _to_bool(_get(get, "block", True))
        return _wrap(_call_daemon("/api/patch_factory/promote", "POST", {"id": pid, "block": block}, timeout=90), "补丁模式已切换")

    def get_cluster_status(self, get=None):
        return _wrap(_call_daemon("/api/cluster/status", "GET", timeout=15))

    def save_cluster_settings(self, get=None):
        enabled = _to_bool(_get(get, "enabled", False))
        listen = str(_get(get, "listen", "")).strip()
        token = str(_get(get, "token", "")).strip()
        node_name = str(_get(get, "node_name", "")).strip()
        if listen and not re.fullmatch(r"[a-zA-Z0-9.:\-\[\]]+:[0-9]{2,5}", listen):
            return {"status": False, "msg": "监听地址格式应为 host:port"}
        payload = {"enabled": enabled, "listen": listen, "token": token, "node_name": node_name}
        return _wrap(_call_daemon("/api/cluster/settings", "POST", payload, timeout=60), "集群设置已保存")

    def save_cluster_peer(self, get=None):
        action = str(_get(get, "action", "add")).strip()
        if action not in ("add", "delete"):
            return {"status": False, "msg": "节点操作仅支持 add 或 delete"}
        url = str(_get(get, "url", "")).strip().rstrip("/")
        if not url or not re.match(r"^https?://[a-zA-Z0-9.:\-\[\]]+", url):
            return {"status": False, "msg": "节点地址需为合法的 http(s):// 地址"}
        if action == "delete":
            payload = {"action": "delete", "url": url}
        else:
            peer = {
                "name": str(_get(get, "name", "")).strip()[:80] or url,
                "url": url,
                "token": str(_get(get, "token", "")).strip(),
                "enable": _to_bool(_get(get, "enable", True)),
            }
            payload = {"action": "add", "peer": peer}
        return _wrap(_call_daemon("/api/cluster/peers", "POST", payload, timeout=60), "节点列表已更新")

    def ping_cluster_peer(self, get=None):
        url = str(_get(get, "url", "")).strip()
        token = str(_get(get, "token", "")).strip()
        if not url:
            return {"status": False, "msg": "缺少节点地址"}
        return _wrap(_call_daemon("/api/cluster/ping", "POST", {"url": url, "token": token}, timeout=20))

    def sync_cluster(self, get=None):
        return _wrap(_call_daemon("/api/cluster/sync", "POST", {}, timeout=90), "集群封禁同步完成")

    def broadcast_cluster(self, get=None):
        btype = str(_get(get, "type", "")).strip()
        if btype not in ("ban", "unban", "patch"):
            return {"status": False, "msg": "广播类型仅支持 ban / unban / patch"}
        payload = {
            "type": btype,
            "ip": str(_get(get, "ip", "")).strip(),
            "sec": _to_int(_get(get, "sec", 3600), 3600),
            "reason": str(_get(get, "reason", "")).strip()[:200],
            "name": str(_get(get, "name", "")).strip()[:120],
            "rule": str(_get(get, "rule", "")).strip()[:8192],
        }
        if btype in ("ban", "unban") and not re.fullmatch(r"[0-9a-fA-F:.]{3,45}", payload["ip"]):
            return {"status": False, "msg": "封禁/解封广播需填写合法 IP 地址"}
        if btype == "patch" and not payload["rule"]:
            return {"status": False, "msg": "下发规则广播需填写规则内容"}
        return _wrap(_call_daemon("/api/cluster/broadcast", "POST", payload, timeout=90), "集群广播指令已下发")

    def get_license_status(self, get=None):
        return _wrap(_call_daemon("/api/license/status", "GET", timeout=20))

    @staticmethod
    def _pack_license_key_param(get):
        key = str(_get(get, "license_key", "") or "").strip()
        if len(key) > 256:
            return None, "LicenseKey 长度不能超过 256 字符"
        return key, None

    def import_rule_pack(self, get=None):
        filename = os.path.basename(str(_get(get, "filename", "pack.kwafpack")).strip()) or "pack.kwafpack"
        if not (filename.endswith(".kwafpack") or filename.endswith(".json")):
            filename = filename + ".kwafpack"
        data_b64 = str(_get(get, "data_base64", "")).strip()
        if not data_b64 or len(data_b64) > 46 * 1024 * 1024:
            return {"status": False, "msg": "规则包数据为空或超过 32MB 上限"}
        key, kerr = self._pack_license_key_param(get)
        if kerr:
            return {"status": False, "msg": kerr}
        payload = {"filename": filename, "data_base64": data_b64}
        if _to_bool(_get(get, "force", False)):
            payload["force"] = True
        if key:
            payload["license_key"] = key
        if _to_bool(_get(get, "save_license_key", False)):
            payload["save_license_key"] = True
        if _to_bool(_get(get, "recover_plaintext", False)):
            payload["recover_plaintext"] = True
        return _wrap(_call_daemon("/api/packs/import", "POST", payload, timeout=120), "规则包导入成功")

    def view_rule_pack(self, get=None):
        filename = os.path.basename(str(_get(get, "filename", "")).strip())
        if not filename or not filename.endswith(".kwafpack"):
            return {"status": False, "msg": "规则包文件名不合法"}
        key, kerr = self._pack_license_key_param(get)
        if kerr:
            return {"status": False, "msg": kerr}
        payload = {"filename": filename}
        if key:
            payload["license_key"] = key
        return _wrap(_call_daemon("/api/packs/view", "POST", payload, timeout=60))

    def decrypt_rule_pack(self, get=None):
        """解开 v0.6.0 历史 KWPK1 加密规则包：支持恢复为明文补丁、导出明文 JSON 或直接查看明文。"""
        filename = os.path.basename(str(_get(get, "filename", "") or "").strip())
        data_b64 = str(_get(get, "data_base64", "") or "").strip()
        if not filename and not data_b64:
            return {"status": False, "msg": "请提供规则包文件名或上传文件内容"}
        if data_b64 and len(data_b64) > 46 * 1024 * 1024:
            return {"status": False, "msg": "规则包数据超过 32MB 上限"}
        key, kerr = self._pack_license_key_param(get)
        if kerr:
            return {"status": False, "msg": kerr}
        payload = {"write_json": _to_bool(_get(get, "write_json", True))}
        if filename:
            payload["filename"] = filename
        if data_b64:
            payload["data_base64"] = data_b64
        if key:
            payload["license_key"] = key
        if _to_bool(_get(get, "save_license_key", False)):
            payload["save_license_key"] = True
        if _to_bool(_get(get, "import_to_patches", False)):
            payload["import_to_patches"] = True
        if _to_bool(_get(get, "force", False)):
            payload["force"] = True
        return _wrap(_call_daemon("/api/packs/decrypt_export", "POST", payload, timeout=120), "规则包解密恢复成功")

    def get_protection_bypass(self, get=None):
        return _wrap(_call_daemon("/api/protection/bypass", "GET", timeout=15))

    def set_protection_bypass(self, get=None):
        enable = _to_bool(_get(get, "enable", True))
        return _wrap(_call_daemon("/api/protection/bypass", "POST", {"enable": enable}, timeout=90))

    def run_rules_precheck(self, get=None):
        payload = {}
        vp = str(_get(get, "virtual_patches", "") or "").strip()
        if vp:
            try:
                parsed = json.loads(vp)
            except Exception as e:
                return {"status": False, "msg": "规则列表 JSON 解析失败：" + str(e)}
            if not isinstance(parsed, list):
                return {"status": False, "msg": "virtual_patches 必须为数组"}
            payload["virtual_patches"] = parsed
        return _wrap(_call_daemon("/api/rules/precheck", "POST", payload, timeout=90))

    def get_rules_precheck_status(self, get=None):
        return _wrap(_call_daemon("/api/rules/precheck/status", "GET", timeout=15))

    def verify_search_spider(self, get=None):
        ip = str(_get(get, "ip", "")).strip()[:64]
        if not ip:
            return {"status": False, "msg": "请提供待验证的 IP 地址"}
        import ipaddress
        import urllib.parse
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"status": False, "msg": "IP 地址格式不正确"}
        return _wrap(_call_daemon("/api/spider/verify?ip=" + urllib.parse.quote(ip), "GET", timeout=15))

    def delete_rule_pack(self, get=None):
        filename = os.path.basename(str(_get(get, "filename", "")).strip())
        if not filename or not filename.endswith(".kwafpack"):
            return {"status": False, "msg": "规则包文件名不合法"}
        return _wrap(_call_daemon("/api/packs/delete", "POST", {"filename": filename}, timeout=60), "规则包已移除")

    def reload_rule_packs(self, get=None):
        return _wrap(_call_daemon("/api/packs/reload", "POST", {}, timeout=60), "规则包已重新加载")

    def get_ssl_precheck(self, get=None):
        return _wrap(_call_daemon("/api/ssl/precheck", "GET", timeout=30))

    def get_param_profile_status(self, get=None):
        return _wrap(_call_daemon("/api/param_profile/status", "GET", timeout=15))

    def reset_param_profile(self, get=None):
        return _wrap(_call_daemon("/api/param_profile/reset", "POST", {}, timeout=30), "参数画像已重置")

    def get_cf_status(self, get=None):
        return _wrap(_call_daemon("/api/cf/status", "GET", timeout=15))

    def sync_cf_ips(self, get=None):
        return _wrap(_call_daemon("/api/cf/sync", "POST", {}, timeout=60), "Cloudflare 官方 IP 段已同步")

    def get_fingerprints(self, get=None):
        ip = str(_get(get, "ip", "")).strip()[:64]
        import urllib.parse
        qs = ("?ip=" + urllib.parse.quote(ip)) if ip else ""
        return _wrap(_call_daemon("/api/fingerprints" + qs, "GET", timeout=15))


    # ------------------------------------------------------------------
    # v26.4.0 误报闭环 / 影子模式 / 性能指标 / Mirror 旁路 / 多机主控
    # ------------------------------------------------------------------

    def list_exceptions(self, get=None):
        return _wrap(_call_daemon("/api/exceptions", "GET", timeout=15), "查询成功")

    def add_exception(self, get=None):
        scope = str(_get(get, "scope", "site_rule")).strip() or "site_rule"
        if scope not in ("site_rule", "uri_rule", "uri_param", "rule_only"):
            return {"status": False, "msg": "加白作用域不合法"}
        host = str(_get(get, "host", "")).strip().lower()
        uri = str(_get(get, "uri", "")).strip()
        param = str(_get(get, "param", "")).strip()
        note = str(_get(get, "note", "")).strip()[:200]
        event_id = _to_int(_get(get, "event_id", 0), 0)
        rule_id = _to_int(_get(get, "rule_id", 0), 0)
        if scope != "rule_only" and host and not re.fullmatch(r"[a-z0-9.*_-]{1,200}", host):
            return {"status": False, "msg": "域名格式不合法：%s" % host[:60]}
        if uri and (not uri.startswith("/") or re.search(r'[\r\n"\s]', uri)):
            return {"status": False, "msg": "URI 路径必须以 / 开头且不含空格或引号"}
        if param and not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", param):
            return {"status": False, "msg": "参数名仅允许字母、数字、下划线与中划线（1-64 位）"}
        payload = {
            "event_id": event_id, "scope": scope, "rule_id": rule_id,
            "host": host, "uri": uri, "param": param, "note": note,
            "save_fp_sample": _to_bool(_get(get, "save_fp_sample", True)),
        }
        return _wrap(_call_daemon("/api/exceptions/add", "POST", payload, timeout=90), "精准加白已生效")

    def delete_exception(self, get=None):
        ex_id = _to_int(_get(get, "id", 0), 0)
        rule_id = _to_int(_get(get, "rule_id", 0), 0)
        if ex_id <= 0 and rule_id <= 0:
            return {"status": False, "msg": "请提供要删除的加白条目 ID"}
        return _wrap(_call_daemon("/api/exceptions/delete", "POST", {"id": ex_id, "rule_id": rule_id}, timeout=90), "加白规则已删除")

    def toggle_exception(self, get=None):
        ex_id = _to_int(_get(get, "id", 0), 0)
        if ex_id <= 0:
            return {"status": False, "msg": "加白条目 ID 无效"}
        return _wrap(_call_daemon("/api/exceptions/toggle", "POST", {"id": ex_id, "enabled": _to_bool(_get(get, "enabled", True))}, timeout=90), "加白状态已更新")

    def list_fp_samples(self, get=None):
        return _wrap(_call_daemon("/api/fp_samples", "GET", timeout=15), "查询成功")

    def clear_fp_samples(self, get=None):
        return _wrap(_call_daemon("/api/fp_samples/clear", "POST", {}, timeout=15), "历史误报样本已清空")

    def get_shadow_status(self, get=None):
        return _wrap(_call_daemon("/api/shadow/status", "GET", timeout=15), "查询成功")

    def promote_shadow_rule(self, get=None):
        rid = _to_int(_get(get, "rule_id", 0), 0)
        if rid <= 0 or rid >= 1000000:
            return {"status": False, "msg": "规则 ID 无效"}
        return _wrap(_call_daemon("/api/shadow/promote", "POST", {"rule_id": rid}, timeout=120), "影子规则已转正")

    def reset_shadow(self, get=None):
        rid = _to_int(_get(get, "rule_id", 0), 0)
        return _wrap(_call_daemon("/api/shadow/reset", "POST", {"rule_id": rid}, timeout=20), "影子统计已清理")

    def get_latency_metrics(self, get=None):
        hours = _to_int(_get(get, "hours", 24), 24)
        hours = max(1, min(24, hours))
        return _wrap(_call_daemon("/api/metrics/latency?hours=%d" % hours, "GET", timeout=15), "查询成功")

    def get_techstack_status(self, get=None):
        return _wrap(_call_daemon("/api/techstack", "GET", timeout=15), "查询成功")

    def save_site_tuning(self, get=None):
        name = str(_get(get, "name", "")).strip()
        if not name or os.path.basename(name) != name or not _SAFE_NAME.match(name):
            return {"status": False, "msg": "站点名称不合法"}
        timeout_sec = _to_int(_get(get, "upstream_timeout_sec", 0), 0)
        if timeout_sec != 0 and (timeout_sec < 10 or timeout_sec > 3600):
            return {"status": False, "msg": "站点回源超时需为 10-3600 秒，或填 0 跟随全局默认"}
        tech_stack = str(_get(get, "tech_stack", "")).strip().lower()
        if tech_stack not in ("", "php", "java", "dotnet", "python", "nodejs", "unknown"):
            return {"status": False, "msg": "技术栈类型不合法"}
        payload = {
            "name": name,
            "upstream_timeout_sec": timeout_sec,
            "tech_stack": tech_stack,
            "tech_stack_prune": _to_bool(_get(get, "tech_stack_prune", False)),
        }
        return _wrap(_call_daemon("/api/site/tuning", "POST", payload, timeout=90), "站点调优配置已保存并热生效")

    def get_mirror_report(self, get=None):
        res = _call_daemon("/api/mirror/report", "GET", timeout=15)
        out = _wrap(res, "查询成功")
        mirrored = []
        try:
            if os.path.isdir(VHOST_DIR):
                for fn in sorted(os.listdir(VHOST_DIR)):
                    if not fn.endswith(".conf"):
                        continue
                    fp = os.path.join(VHOST_DIR, fn)
                    try:
                        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                            if "# BEGIN KWAF_MIRROR" in f.read():
                                mirrored.append(fn[:-5])
                    except Exception:
                        continue
        except Exception:
            pass
        out["nginx_mirror_sites"] = mirrored
        return out

    def reset_mirror(self, get=None):
        return _wrap(_call_daemon("/api/mirror/reset", "POST", {}, timeout=15), "Mirror 观察统计已清零")

    def set_mirror_nginx(self, get=None):
        site = str(_get(get, "site", "")).strip()
        enable = _to_bool(_get(get, "enable", True))
        if not site or os.path.basename(site) != site or not _SAFE_NAME.match(site):
            return {"status": False, "msg": "站点名称不合法"}
        vhost_path = os.path.join(VHOST_DIR, site + ".conf")
        if not os.path.isfile(vhost_path):
            return {"status": False, "msg": "未找到站点 Nginx 配置文件：" + vhost_path}
        nginx_bin = _nginx_binary()
        if not nginx_bin:
            return {"status": False, "msg": "未找到 Nginx 可执行文件，无法校验配置"}

        cfg_now = _call_daemon("/api/config", "GET", timeout=15)
        prev_mirror_enabled = bool(cfg_now.get("mirror_enabled"))
        listen_addr = str(cfg_now.get("mirror_listen") or "127.0.0.1:18081").strip()

        # 开启 mirror 前先启动核心 Mirror 监听器
        if enable and not prev_mirror_enabled:
            dr = _call_daemon("/api/config", "POST", {"mirror_enabled": True, "mirror_listen": listen_addr}, timeout=60)
            if not dr.get("ok"):
                return {"status": False, "msg": "启动 Mirror 监听器失败：" + str(dr.get("error") or dr.get("msg") or "")}

        try:
            with open(vhost_path, "r", encoding="utf-8") as f:
                orig_text = f.read()
        except Exception as e:
            if enable and not prev_mirror_enabled:
                _call_daemon("/api/config", "POST", {"mirror_enabled": False}, timeout=30)
            return {"status": False, "msg": "读取站点配置失败：" + str(e)}

        clean_text = _strip_mirror_markers(orig_text)
        new_text = clean_text
        inserted_count = 0
        if enable:
            positions = _server_block_closing_positions(clean_text)
            if not positions:
                return {"status": False, "msg": "未能在该站点配置中识别到 server {} 块，未做修改"}
            block = _render_mirror_block(listen_addr)
            for pos in reversed(positions):
                new_text = new_text[:pos] + block + new_text[pos:]
            inserted_count = len(positions)

        if new_text != orig_text:
            try:
                shutil.copy2(vhost_path, vhost_path + ".kwaf_mirror.bak")
                with open(vhost_path, "w", encoding="utf-8") as f:
                    f.write(new_text)
            except Exception as e:
                return {"status": False, "msg": "写入站点配置失败：" + str(e)}

        def _nginx_t():
            try:
                return subprocess.run([nginx_bin, "-t"], capture_output=True, text=True, timeout=25)
            except Exception as e:
                return None

        t = _nginx_t()
        if t is None or t.returncode != 0:
            err_out = ((t.stderr or "") + (t.stdout or ""))[-600:] if t else "执行超时"
            with open(vhost_path, "w", encoding="utf-8") as f:
                f.write(orig_text)
            _nginx_t()
            if enable and not prev_mirror_enabled:
                _call_daemon("/api/config", "POST", {"mirror_enabled": False}, timeout=30)
            return {"status": False, "msg": "Nginx 配置校验未通过，已自动回滚原配置。详情：" + err_out}

        try:
            rl = subprocess.run([nginx_bin, "-s", "reload"], capture_output=True, text=True, timeout=25)
        except Exception as e:
            rl = None
        if rl is None or rl.returncode != 0:
            with open(vhost_path, "w", encoding="utf-8") as f:
                f.write(orig_text)
            subprocess.run([nginx_bin, "-s", "reload"], capture_output=True, text=True, timeout=25)
            if enable and not prev_mirror_enabled:
                _call_daemon("/api/config", "POST", {"mirror_enabled": False}, timeout=30)
            return {"status": False, "msg": "Nginx reload 失败，已回滚配置并恢复 reload"}

        # 关闭 mirror 时若没有任何其他站点使用 mirror，则同步关闭核心监听器
        other_mirror = False
        if not enable:
            try:
                for fn in os.listdir(VHOST_DIR):
                    if fn.endswith(".conf") and os.path.join(VHOST_DIR, fn) != vhost_path:
                        with open(os.path.join(VHOST_DIR, fn), "r", encoding="utf-8", errors="ignore") as f:
                            if "# BEGIN KWAF_MIRROR" in f.read():
                                other_mirror = True
                                break
            except Exception:
                pass
        if not enable and not other_mirror and prev_mirror_enabled:
            _call_daemon("/api/config", "POST", {"mirror_enabled": False}, timeout=30)

        if enable:
            return {"status": True, "msg": "已为站点「%s」的 %d 个 server 块接入 Nginx mirror 旁路观察，业务流量零延迟影响，可到下方查看评估报告。" % (site, inserted_count)}
        return {"status": True, "msg": "已移除站点「%s」的 mirror 旁路观察配置并重载 Nginx。" % site}

    def get_master_overview(self, get=None):
        return _wrap(_call_daemon("/api/cluster/overview", "GET", timeout=30), "查询成功")

    def push_master_policy(self, get=None):
        raw = str(_get(get, "payload", "")).strip()
        try:
            data = json.loads(raw) if raw else {}
        except Exception as e:
            return {"status": False, "msg": "参数 JSON 解析失败：%s" % e}
        if not isinstance(data, dict):
            return {"status": False, "msg": "参数格式错误"}
        flags = {}
        for k in ("push_whitelist", "push_blacklist", "push_patches", "push_exceptions"):
            flags[k] = _to_bool(data.get(k, False))
        if not any(flags.values()):
            return {"status": False, "msg": "请至少勾选一项要下发的策略内容"}
        peer_urls = data.get("peer_urls")
        clean_peers = []
        if isinstance(peer_urls, list):
            for u in peer_urls:
                s = str(u).strip()
                if s.startswith("http://") or s.startswith("https://"):
                    clean_peers.append(s[:200])
        ban_sec = _to_int(data.get("ban_sec", 1800), 1800)
        if ban_sec < 60 or ban_sec > 864000:
            return {"status": False, "msg": "封禁同步时长需在 60-864000 秒之间"}
        payload = dict(flags)
        payload["peer_urls"] = clean_peers
        payload["ban_sec"] = ban_sec
        return _wrap(_call_daemon("/api/cluster/push_policy", "POST", payload, timeout=90), "策略已下发")
