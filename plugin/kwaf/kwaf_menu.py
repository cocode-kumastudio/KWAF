#!/usr/bin/env python3
"""
KWAF 宝塔左侧一级菜单与原生页面集成工具
用法：
    python3 kwaf_menu.py apply    # 注入菜单、路由、图标并重启面板（同时开启菜单自愈保护）
    python3 kwaf_menu.py restore  # 移除注入（保留用户其它菜单改动）、关闭自愈并重启面板
    python3 kwaf_menu.py ensure   # 供看门狗调用：仅在自愈保护开启且注入丢失时重注入（幂等）
    python3 kwaf_menu.py status   # 查看当前集成状态

安全设计：
- 所有首次修改的文件原样备份到 /www/server/kwaf/menu_backup/（绝不覆盖已有原始备份）。
- 所有代码注入都带唯一开始/结束标记，apply 幂等，restore 只删标记块，不粗暴覆盖备份。
- menu.json / local_menu.json 采用精确增删 id == 'memuAkwaf' 节点，保留用户后续调整。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

PANEL = "/www/server/panel"
KWAF_HOME = "/www/server/kwaf"
BACKUP_DIR = os.path.join(KWAF_HOME, "menu_backup")

MENU_JSON = os.path.join(PANEL, "config/menu.json")
LOCAL_MENU_JSON = os.path.join(PANEL, "config/local_menu.json")
ROUTER_JS = os.path.join(PANEL, "BTPanel/static/js/router.js")
INDEX_JS = os.path.join(PANEL, "BTPanel/static/js/index.js")
MAIN_JS = os.path.join(PANEL, "BTPanel/static/js/main.js")
MAIN_LEGACY_JS = os.path.join(PANEL, "BTPanel/static/js/main-legacy.js")
INDEX_HTML = os.path.join(PANEL, "BTPanel/templates/default/index.html")
INIT_PY = os.path.join(PANEL, "BTPanel/__init__.py")

MENU_ID = "memuAkwaf"
MENU_FLAG = os.path.join(KWAF_HOME, "menu_enabled.flag")

ROUTE_BEGIN = "/*KWAF_ROUTE_BEGIN*/"
ROUTE_END = "/*KWAF_ROUTE_END*/"

PY_ROUTE_BEGIN = "# === KWAF MENU ROUTE BEGIN ==="
PY_ROUTE_END = "# === KWAF MENU ROUTE END ==="

SVG_BEGIN = "<!--KWAF_SVG_BEGIN-->"
SVG_END = "<!--KWAF_SVG_END-->"

MENU_ITEM = {
    "title": "KWAF",
    "href": "/kwaf",
    "class": "menu-kwaf",
    "id": MENU_ID,
    "sort": 8.5,
    "show": True,
    "children": [],
}

ROUTE_SNIPPET_TPL = (
    ROUTE_BEGIN
    + "{name:'kwaf',path:'/kwaf',meta:{title:'KWAF',sort:8.5},"
    + "component:n({name:'KwafIframePage',setup(){return()=>e('iframe',{"
    + "src:'/kwaf/index.html?v=__STAMP__',title:'KWAF',class:'w-full border-none',"
    + "style:{width:'100%',height:'calc(100vh - 110px)',minHeight:'780px',display:'block',background:'transparent'},"
    + "'allowtransparency':'true',allow:'fullscreen; clipboard-read; clipboard-write',allowfullscreen:'allowfullscreen'"
    + "})}})}"
    + ROUTE_END
    + ","
)

PY_ROUTE_SNIPPET = "\n\n".join([
    PY_ROUTE_BEGIN,
    "@app.route('/kwaf', methods=method_all)",
    "@app.route('/kwaf/', methods=method_all)",
    "def kwaf_console(pdata=None):",
    "    comReturn = comm.local()",
    "    if comReturn: return comReturn",
    "    return render_template('index.html', data={})",
    PY_ROUTE_END,
    "",
]) + "\n"

SVG_SYMBOLS = (
    SVG_BEGIN
    + '<symbol viewBox="0 0 24 24" fill="none" id="icon-menu-aapanel-kwaf">'
    + '<path d="M12 2.6 4.2 5.6v5.9c0 4.9 3.3 9 7.8 10.6 4.5-1.6 7.8-5.7 7.8-10.6V5.6L12 2.6Z" style="stroke:var(--bt-menu-icon-color,currentColor)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    + '<path d="m8.5 12.1 2.4 2.4 4.7-4.8" style="stroke:var(--bt-menu-icon-color,currentColor)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    + '</symbol>'
    + '<symbol viewBox="0 0 24 24" fill="none" id="icon-menu-aapanel-kwaf-active">'
    + '<path d="M12 2.3c.35 0 .7.06 1.03.2l6.9 2.7c.75.29 1.27 1 1.27 1.8v4.7c0 5.3-3.6 9.8-8.4 11.5-.5.18-1.1.18-1.6 0-4.8-1.7-8.4-6.2-8.4-11.5V7c0-.8.52-1.51 1.27-1.8l6.9-2.7c.33-.14.68-.2 1.03-.2Z" style="fill:var(--bt-menu-icon-stroke-color,currentColor)" fill-rule="evenodd"/>'
    + '<path d="m8.4 12.2 2.4 2.4 4.8-4.9" style="stroke:var(--bt-menu-icon-fill-color,#2b2c2d)" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>'
    + '</symbol>'
    + SVG_END
)


def read_text(p):
    with open(p, "r", encoding="utf-8") as f:
        return f.read()


def write_text(p, s):
    tmp = p + ".kwaf.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(s)
    shutil.copystat(p, tmp) if os.path.exists(p) else None
    os.replace(tmp, p)


def backup_once(paths):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    manifest_path = os.path.join(BACKUP_DIR, "manifest.json")
    manifest = {}
    if os.path.isfile(manifest_path):
        try:
            manifest = json.loads(read_text(manifest_path))
        except Exception:
            manifest = {}
    for p in paths:
        key = os.path.relpath(p, PANEL)
        if key in manifest:
            continue
        entry = {"existed": os.path.isfile(p), "orig_v": None}
        if entry["existed"]:
            dst = os.path.join(BACKUP_DIR, key)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(p, dst)
            if p in (INDEX_HTML, INDEX_JS, MAIN_JS):
                m = re.search(r"(?:index|main|router)\.js\?v=([^'\"`]+)", read_text(p))
                if m:
                    entry["orig_v"] = m.group(1)
        manifest[key] = entry
    write_text(manifest_path, json.dumps(manifest, indent=2))


def patch_menu_file(path):
    data = json.loads(read_text(path))
    items = data.get("menu", [])
    items = [m for m in items if m.get("id") != MENU_ID]
    pos = None
    for anchor in ("memu_btwaf", "memuAfirewall", "memuAsite"):
        for i, m in enumerate(items):
            if m.get("id") == anchor:
                pos = i + 1
                break
        if pos is not None:
            break
    if pos is None:
        pos = min(3, len(items))
    item = dict(MENU_ITEM)
    item["children"] = []
    items.insert(pos, item)
    data["menu"] = items
    write_text(path, json.dumps(data, ensure_ascii=False))


def unpatch_menu_file(path):
    data = json.loads(read_text(path))
    data["menu"] = [m for m in data.get("menu", []) if m.get("id") != MENU_ID]
    write_text(path, json.dumps(data, ensure_ascii=False))


def strip_between(text, begin, end):
    pat = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.S)
    return pat.sub("", text)


def _strip_router_block(s):
    pat = re.compile(r",*\s*" + re.escape(ROUTE_BEGIN) + r".*?" + re.escape(ROUTE_END) + r",*", re.S)
    s = pat.sub(",", s)
    while ",," in s:
        s = s.replace(",,", ",")
    return s


def patch_router(stamp="kwaf"):
    s = read_text(ROUTER_JS)
    s = _strip_router_block(s)
    if s.count("...X]") != 1:
        raise RuntimeError("router.js 插入点 ...X] 数量异常，拒绝注入以免破坏前端路由")
    snippet = ROUTE_SNIPPET_TPL.replace("__STAMP__", stamp)
    s = s.replace("...X]", snippet + "...X]", 1)
    if ",," in s or s.count(ROUTE_BEGIN) != 1:
        raise RuntimeError("router.js 注入后校验失败（存在连续逗号或重复注入块），拒绝写入")
    write_text(ROUTER_JS, s)


def unpatch_router():
    s = read_text(ROUTER_JS)
    s = _strip_router_block(s)
    if ",," in s:
        raise RuntimeError("router.js 清理后仍存在连续逗号，拒绝写入")
    write_text(ROUTER_JS, s)


def patch_svg_file(path, strict=True):
    if not os.path.isfile(path):
        return
    s = read_text(path)
    s = strip_between(s, SVG_BEGIN, SVG_END)
    if 'id="icon-menu-aapanel-kwaf"' not in s:
        m = re.search(r"(\w+)\.innerHTML\s*=\s*`\s*(?=<symbol)", s)
        if not m:
            if strict:
                raise RuntimeError("未找到 SVG sprite innerHTML 注入点: " + path)
            return
        idx = m.end()
        s = s[:idx] + SVG_SYMBOLS + s[idx:]
    write_text(path, s)


def bump_cache_versions(stamp):
    s = read_text(INDEX_HTML)
    s = re.sub(r"(\./static/js/index\.js\?v=)[^'\"\s>]+", r"\1" + stamp, s)
    write_text(INDEX_HTML, s)

    s = read_text(INDEX_JS)
    s = re.sub(r"(\./main\.js\?v=)[^'\"`]+", r"\1" + stamp, s)
    write_text(INDEX_JS, s)

    for mpath in (MAIN_JS, MAIN_LEGACY_JS):
        if not os.path.isfile(mpath):
            continue
        s = read_text(mpath)
        s = re.sub(r"(\./router\.js\?v=)[^'\"`]+", r"\1" + stamp, s)
        write_text(mpath, s)


def patch_init_py():
    s = read_text(INIT_PY)
    s = strip_between(s, PY_ROUTE_BEGIN, PY_ROUTE_END)
    s = re.sub(re.escape(PY_ROUTE_BEGIN) + r".*?" + re.escape(PY_ROUTE_END) + r"\n*", "", s, flags=re.S)
    anchor = "@app.route('/waf', methods=method_all)"
    if anchor not in s:
        raise RuntimeError("BTPanel/__init__.py 未找到 /waf 路由锚点")
    s = s.replace(anchor, PY_ROUTE_SNIPPET + "\n" + anchor, 1)
    write_text(INIT_PY, s)
    py = "/www/server/panel/pyenv/bin/python3"
    try:
        r = subprocess.run([py, "-m", "py_compile", INIT_PY], capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise RuntimeError("py_compile failed: " + (r.stderr or r.stdout))
    except Exception:
        orig = os.path.join(BACKUP_DIR, "BTPanel/__init__.py")
        if os.path.isfile(orig):
            shutil.copy2(orig, INIT_PY)
        raise


def unpatch_init_py():
    s = read_text(INIT_PY)
    s = re.sub(r"\n*" + re.escape(PY_ROUTE_BEGIN) + r".*?" + re.escape(PY_ROUTE_END) + r"\n*", "\n\n", s, flags=re.S)
    write_text(INIT_PY, s)
    subprocess.run(["/www/server/panel/pyenv/bin/python3", "-m", "py_compile", INIT_PY], timeout=20)


def restart_panel():
    if os.path.isfile("/etc/init.d/bt"):
        subprocess.run(["/etc/init.d/bt", "restart"], timeout=90, check=False)
    else:
        subprocess.run(["bt", "restart"], timeout=90, check=False)


def sync_plugin_icon():
    src = os.path.join(PANEL, "plugin", "kwaf", "icon.svg")
    if not os.path.isfile(src):
        return
    for dst_dir in (
        os.path.join(PANEL, "BTPanel/static/img/soft_ico"),
        os.path.join(PANEL, "BTPanel/static/vite/images/soft_ico"),
    ):
        try:
            os.makedirs(dst_dir, exist_ok=True)
            shutil.copy2(src, os.path.join(dst_dir, "ico-kwaf.svg"))
        except Exception:
            pass


def apply(restart=True):
    targets = [MENU_JSON, ROUTER_JS, INDEX_JS, MAIN_JS, INDEX_HTML, INIT_PY]
    if os.path.isfile(LOCAL_MENU_JSON):
        targets.append(LOCAL_MENU_JSON)
    backup_once(targets)

    stamp = "kwaf" + str(int(time.time()))
    patch_menu_file(MENU_JSON)
    if os.path.isfile(LOCAL_MENU_JSON):
        patch_menu_file(LOCAL_MENU_JSON)
    patch_router(stamp)
    patch_svg_file(MAIN_JS, strict=True)
    patch_svg_file(MAIN_LEGACY_JS, strict=False)
    patch_init_py()
    bump_cache_versions(stamp)
    sync_plugin_icon()

    os.makedirs(KWAF_HOME, exist_ok=True)
    self_dst = os.path.join(KWAF_HOME, "kwaf_menu.py")
    if os.path.abspath(__file__) != os.path.abspath(self_dst):
        shutil.copy2(os.path.abspath(__file__), self_dst)
        os.chmod(self_dst, 0o755)

    os.makedirs(KWAF_HOME, exist_ok=True)
    write_text(MENU_FLAG, json.dumps({"enabled": True, "ts": int(time.time())}))

    if restart:
        restart_panel()
    return True


def restore(restart=True):
    # 先撤下自愈保护开关，确保用户主动移除菜单后不会被看门狗自动恢复
    if os.path.isfile(MENU_FLAG):
        try:
            os.remove(MENU_FLAG)
        except Exception:
            pass
    for p in (MENU_JSON, LOCAL_MENU_JSON):
        if os.path.isfile(p):
            unpatch_menu_file(p)
    if os.path.isfile(ROUTER_JS):
        unpatch_router()
    for p in (MAIN_JS, MAIN_LEGACY_JS):
        if os.path.isfile(p):
            s = strip_between(read_text(p), SVG_BEGIN, SVG_END)
            write_text(p, s)
    if os.path.isfile(INIT_PY):
        unpatch_init_py()
    if restart:
        restart_panel()
    return True


def _safe_read(p):
    try:
        return read_text(p) if os.path.isfile(p) else ""
    except Exception:
        return ""


def status():
    out = {}
    for p in (MENU_JSON, LOCAL_MENU_JSON):
        key = os.path.basename(p)
        raw = _safe_read(p)
        if not raw:
            continue
        try:
            d = json.loads(raw)
            out[key] = any(isinstance(m, dict) and m.get("id") == MENU_ID for m in d.get("menu", []))
        except Exception:
            out[key] = False
    r = _safe_read(ROUTER_JS)
    out["router"] = ROUTE_BEGIN in r
    m = _safe_read(MAIN_JS)
    out["svg_symbol"] = 'id="icon-menu-aapanel-kwaf"' in m
    i = _safe_read(INIT_PY)
    out["flask_route"] = PY_ROUTE_BEGIN in i
    out["plugin_dir"] = os.path.isdir(os.path.join(PANEL, "plugin/kwaf"))
    return out


def _integration_complete(st):
    keys = ["menu.json", "router", "svg_symbol", "flask_route", "plugin_dir"]
    if os.path.isfile(LOCAL_MENU_JSON):
        keys.append("local_menu.json")
    return all(bool(st.get(k)) for k in keys)


def ensure(restart=True):
    """供外部看门狗周期调用：仅在 apply 标记存在且注入项被覆盖/丢失时重注入，正常状态下零写盘零重启。"""
    if not os.path.isfile(MENU_FLAG):
        return {"ok": True, "healed": False, "skipped": True, "reason": "menu_selfheal_disabled"}
    if not os.path.isdir(os.path.join(PANEL, "plugin/kwaf")):
        return {"ok": True, "healed": False, "skipped": True, "reason": "plugin_not_installed"}

    lock_f = None
    try:
        import fcntl
        os.makedirs(KWAF_HOME, exist_ok=True)
        lock_f = open(os.path.join(KWAF_HOME, "menu_ensure.lock"), "w")
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            return {"ok": True, "healed": False, "skipped": True, "reason": "another_ensure_running"}
    except ImportError:
        lock_f = None

    try:
        before = status()
        if _integration_complete(before):
            return {"ok": True, "healed": False, "status": before}
        apply(restart=restart)
        after = status()
        return {"ok": True, "healed": True, "before": before, "status": after, "complete": _integration_complete(after)}
    finally:
        if lock_f is not None:
            lock_f.close()


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    do_restart = "--no-restart" not in sys.argv
    if action == "apply":
        apply(restart=do_restart)
        print(json.dumps({"ok": True, "status": status()}, ensure_ascii=False))
    elif action == "restore":
        restore(restart=do_restart)
        print(json.dumps({"ok": True, "status": status()}, ensure_ascii=False))
    elif action == "ensure":
        print(json.dumps(ensure(restart=do_restart), ensure_ascii=False))
    else:
        print(json.dumps(status(), ensure_ascii=False, indent=2))
