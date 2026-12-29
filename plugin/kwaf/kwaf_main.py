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
                version = json.load(f).get("versions", "0.5.1")
        except Exception:
            version = "0.5.1"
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
        }
        clean = {k: v for k, v in patch.items() if k in allowed}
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
