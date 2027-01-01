#!/usr/bin/env python3
"""
KWAF 宝塔左侧一级菜单与原生页面集成工具
用法：
    python3 kwaf_menu.py apply    # 注入菜单、路由、图标与加载占位（仅在服务端文件实际变更时重启面板）
    python3 kwaf_menu.py restore  # 移除注入（保留用户其它菜单改动）、关闭自愈，必要时重启面板
    python3 kwaf_menu.py ensure   # 供看门狗调用：仅在自愈保护开启且注入丢失时重注入（幂等）
    python3 kwaf_menu.py status   # 查看当前集成状态

安全与稳定性设计（避免升级后白屏 / 慢加载）：
- 所有首次修改的文件原样备份到 /www/server/kwaf/menu_backup/（绝不覆盖已有原始备份）。
- 所有代码注入都带唯一开始/结束标记，apply 幂等，restore 只删标记块，不粗暴覆盖备份。
- menu.json / local_menu.json 采用精确增删 id == 'memuAkwaf' 节点，保留用户后续调整。
- 所有写入均为“内容有变化才落盘”；重复执行 apply 零写盘、零重启、不改变浏览器 ?v= 缓存键。
- 静态资源 ?v= 采用各自文件内容哈希：只有对应文件字节真的变化才失效该文件缓存，不拖累其它大体积公共库。
- 菜单补丁不再硬编码 Vue 压缩导出名（n/e），而是从 vue-lib.js 导出表和 router.js import 语句动态解析。
- 重启面板走 /etc/init.d/bt restart 后做带浏览器 UA 的本地健康探测，失败自动重试一次并记录日志。
"""
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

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
VUE_LIB_JS = os.path.join(PANEL, "BTPanel/static/js/vue-lib.js")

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
    + "component:__DC__({name:'KwafIframePage',setup(){return()=>__H__('iframe',{"
    + "src:'/kwaf/index.html',title:'KWAF',class:'w-full border-none',"
    + "style:{width:'100%',height:'calc(100vh - 110px)',minHeight:'780px',display:'block',background:'transparent'},"
    + "'allowtransparency':'true',allow:'fullscreen; clipboard-read; clipboard-write',allowfullscreen:'allowfullscreen'"
    + "})}})}"
    + ROUTE_END
    + ","
)

PRELOAD_BEGIN = "<!--KWAF_PRELOAD_BEGIN-->"
PRELOAD_END = "<!--KWAF_PRELOAD_END-->"

BOOT_BEGIN = "<!--KWAF_BOOT_BEGIN-->"
BOOT_END = "<!--KWAF_BOOT_END-->"
BOOT_PLACEHOLDER = (
    BOOT_BEGIN
    + '<div style="position:fixed;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;'
    + 'pointer-events:none;font:14px/1.6 -apple-system,BlinkMacSystemFont,Segoe UI,PingFang SC,Microsoft YaHei,sans-serif;color:#409eff">'
    + '<div style="width:32px;height:32px;border:3px solid rgba(64,158,255,.22);border-top-color:#409eff;border-radius:50%;'
    + 'animation:kwafBootSpin .8s linear infinite;margin-bottom:12px"></div>'
    + '<div>面板组件加载中，请稍候…</div>'
    + '<style>@keyframes kwafBootSpin{to{transform:rotate(360deg)}}</style></div>'
    + BOOT_END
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


def write_text_if_changed(p, s):
    """仅在内容确实变化时写盘，返回是否发生了写入。"""
    try:
        if os.path.isfile(p) and read_text(p) == s:
            return False
    except Exception:
        pass
    write_text(p, s)
    return True


def _sha10(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:10]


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
    return write_text_if_changed(path, json.dumps(data, ensure_ascii=False))


def unpatch_menu_file(path):
    data = json.loads(read_text(path))
    data["menu"] = [m for m in data.get("menu", []) if m.get("id") != MENU_ID]
    return write_text_if_changed(path, json.dumps(data, ensure_ascii=False))


def strip_between(text, begin, end):
    pat = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.S)
    return pat.sub("", text)


def _strip_router_block(s):
    # 注入形态固定为 BEGIN...END, 紧邻 ...X]，按原样精确移除即可恢复原字节
    pat = re.compile(r"\s*" + re.escape(ROUTE_BEGIN) + r".*?" + re.escape(ROUTE_END) + r",?", re.S)
    s = pat.sub("", s)
    # 兼容旧版本残留的前导逗号形态
    s = re.sub(r",\s*,(?=\s*(?:\.\.\.X\]))", ",", s)
    return s


def resolve_vue_helpers(router_src):
    """从 vue-lib.js 导出表和 router.js 的 import 语句解析 defineComponent / h 的本地别名，失败回退 n / e。"""
    dc_local, h_local = "n", "e"
    try:
        if not os.path.isfile(VUE_LIB_JS):
            return dc_local, h_local
        lib = read_text(VUE_LIB_JS)
        m_dc = re.search(
            r"function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{return\s+[^{}]{0,60}\{name:",
            lib,
        )
        m_h = re.search(
            r"function\s+([A-Za-z_$][\w$]*)\s*\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*\{\s*try\s*\{\s*[\w$]+\(-1\);",
            lib,
        )
        if not m_dc or not m_h:
            return dc_local, h_local
        exports = {}
        for blk in re.findall(r"export\{([^}]*)\}", lib):
            for internal, exported in re.findall(r"([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)", blk):
                exports[internal] = exported
        exp_dc, exp_h = exports.get(m_dc.group(1)), exports.get(m_h.group(1))
        im = re.search(r'import\{([^}]*)\}from["\']\./vue-lib\.js[^"\']*["\']', router_src)
        if not im or not exp_dc or not exp_h:
            return dc_local, h_local
        local_map = {}
        for part in (x.strip() for x in im.group(1).split(",")):
            if not part:
                continue
            a, b = part.split(" as ") if " as " in part else (part, part)
            local_map[a.strip()] = b.strip()
        valid = re.compile(r"^[A-Za-z_$][\w$]*$")
        if valid.match(local_map.get(exp_dc, "")) and valid.match(local_map.get(exp_h, "")):
            dc_local, h_local = local_map[exp_dc], local_map[exp_h]
    except Exception:
        pass
    return dc_local, h_local


def patch_router(stamp=None):
    s = read_text(ROUTER_JS)
    s = _strip_router_block(s)
    if s.count("...X]") != 1:
        raise RuntimeError("router.js 插入点 ...X] 数量异常，拒绝注入以免破坏前端路由")
    dc_local, h_local = resolve_vue_helpers(s)
    snippet = ROUTE_SNIPPET_TPL.replace("__DC__", dc_local).replace("__H__", h_local)
    s = s.replace("...X]", snippet + "...X]", 1)
    if ",," in s or s.count(ROUTE_BEGIN) != 1:
        raise RuntimeError("router.js 注入后校验失败（存在连续逗号或重复注入块），拒绝写入")
    return write_text_if_changed(ROUTER_JS, s)


def unpatch_router():
    s = read_text(ROUTER_JS)
    s = _strip_router_block(s)
    if ",," in s:
        raise RuntimeError("router.js 清理后仍存在连续逗号，拒绝写入")
    return write_text_if_changed(ROUTER_JS, s)


def patch_svg_file(path, strict=True):
    if not os.path.isfile(path):
        return False
    orig = read_text(path)
    s = strip_between(orig, SVG_BEGIN, SVG_END)
    if 'id="icon-menu-aapanel-kwaf"' not in s:
        m = re.search(r"(\w+)\.innerHTML\s*=\s*`\s*(?=<symbol)", s)
        if not m:
            if strict:
                raise RuntimeError("未找到 SVG sprite innerHTML 注入点: " + path)
            return False
        idx = m.end()
        s = s[:idx] + SVG_SYMBOLS + s[idx:]
    return write_text_if_changed(path, s)


def _content_stamp(path, dep_pattern):
    """对文件内容计算哈希时先归一化依赖引用的 ?v=，避免缓存键参与自身哈希造成每次变化。"""
    if not os.path.isfile(path):
        return "kwafdefault"
    s = read_text(path)
    s = re.sub(dep_pattern, lambda m: m.group(0).split("?")[0] + "?v=_", s)
    return "kwaf" + hashlib.sha256(s.encode("utf-8")).hexdigest()[:10]


def bump_cache_versions(stamp=None):
    """按被引用文件自身内容哈希更新 ?v=：内容不变时 ?v= 保持不变，浏览器缓存不失效。"""
    changed = False
    if stamp:
        i_stamp = m_stamp = r_stamp = stamp
    else:
        r_stamp = _content_stamp(ROUTER_JS, r"\.\/[^'\"`\s]*\.js\?v=[^'\"`\s]+")
        m_stamp = _content_stamp(MAIN_JS, r"\.\/router\.js\?v=[^'\"`\s]+")
        i_stamp = _content_stamp(INDEX_JS, r"\.\/main\.js\?v=[^'\"`\s]+")

    s = re.sub(r"(\./static/js/index\.js\?v=)[^'\"\s>]+", lambda m: m.group(1) + i_stamp, read_text(INDEX_HTML))
    changed |= write_text_if_changed(INDEX_HTML, s)

    s = re.sub(r"(\./main\.js\?v=)[^'\"`]+", lambda m: m.group(1) + m_stamp, read_text(INDEX_JS))
    changed |= write_text_if_changed(INDEX_JS, s)

    for mpath in (MAIN_JS, MAIN_LEGACY_JS):
        if not os.path.isfile(mpath):
            continue
        s = re.sub(r"(\./router\.js\?v=)[^'\"`]+", lambda m: m.group(1) + r_stamp, read_text(mpath))
        changed |= write_text_if_changed(mpath, s)
    return changed


def patch_boot_placeholder():
    """在 #root 内放置加载占位（Vue mount 时自动替换），慢带宽下不再长时间纯白屏。"""
    if not os.path.isfile(INDEX_HTML):
        return False
    s = read_text(INDEX_HTML)
    s = strip_between(s, BOOT_BEGIN, BOOT_END)
    if "<div id=root></div>" in s:
        s = s.replace("<div id=root></div>", "<div id=root>" + BOOT_PLACEHOLDER + "</div>", 1)
    elif '<div id="root"></div>' in s:
        s = s.replace('<div id="root"></div>', '<div id="root">' + BOOT_PLACEHOLDER + "</div>", 1)
    return write_text_if_changed(INDEX_HTML, s)


def unpatch_boot_placeholder():
    if not os.path.isfile(INDEX_HTML):
        return False
    s = strip_between(read_text(INDEX_HTML), BOOT_BEGIN, BOOT_END)
    return write_text_if_changed(INDEX_HTML, s)


def _collect_preload_hrefs():
    """按当前 main.js / router.js 中真实的 ?v= 引用收集首屏关键模块，避免预加载 URL 与运行时不一致。"""
    found = {}
    static_dir = os.path.dirname(MAIN_JS)

    def add_ref(ref):
        m = re.match(r"^\./([A-Za-z0-9_.-]+\.js)(\?v=[^'\"`\s)]+)?$", ref)
        if not m:
            return
        name, q = m.group(1), (m.group(2) or "")
        if name.endswith("-legacy.js") or name in ("index-legacy.js", "polyfills-legacy.js"):
            return
        if not os.path.isfile(os.path.join(static_dir, name)):
            return
        if name not in found:
            found[name] = name + q

    main_refs = []
    router_static = []
    home_refs = []
    main_url = "main.js"

    try:
        idx_s = read_text(INDEX_JS) if os.path.isfile(INDEX_JS) else ""
        m = re.search(r"\./main\.js\?v=[^'\"`\s)]+", idx_s)
        if m:
            main_url = m.group(0)[2:]
    except Exception:
        pass

    try:
        main_s = read_text(MAIN_JS) if os.path.isfile(MAIN_JS) else ""
        for m in re.finditer(r"(\./[A-Za-z0-9_.-]+\.js\?v=[^'\"`\s)]+)", main_s):
            ref = m.group(1)
            add_ref(ref)
            nm = ref[2:].split("?")[0]
            if nm.startswith("panel-view-"):
                continue
            if ref not in main_refs:
                main_refs.append(ref)
    except Exception:
        main_refs = []

    try:
        r_s = read_text(ROUTER_JS) if os.path.isfile(ROUTER_JS) else ""
        for m in re.finditer(r'from"\./([A-Za-z0-9_.-]+\.js\?v=[^"\'`\s)]+)"', r_s):
            ref = "./" + m.group(1)
            add_ref(ref)
            if ref not in router_static:
                router_static.append(ref)
        m = re.search(r"\./panel-view-home\.js\?v=[^'\"`\s)]+", r_s)
        if m:
            home_refs.append(m.group(0))
            add_ref(home_refs[0])
    except Exception:
        router_static = []

    by_name = {}
    for ref in main_refs + router_static + home_refs:
        by_name.setdefault(ref[2:].split("?")[0], ref[2:])
    main_rel = main_url if main_url.startswith("main.js") else "main.js"
    by_name["main.js"] = main_rel
    found["main.js"] = "main.js"

    # 运行时二次动态引入的首页基础库，一并提前并发预取，消除后续串行波次
    extra_runtime = (
        "btpanel-runtime-lib.js", "vueuse-lib.js", "btpanel-request-lib.js",
        "rolldown-runtime.js", "btpanel-panel-business-services-lib.js",
        "btpanel-ui-lib.js", "btpanel-panel-business-api-lib.js", "layout.js",
    )
    # 对未直接出现在 main/router 中的 extra_runtime，从组件库源码中解析其实际引用串
    comp_js = os.path.join(static_dir, "btpanel-panel-business-components-lib.js")
    comp_s = read_text(comp_js) if os.path.isfile(comp_js) else ""
    for en in extra_runtime:
        if en in by_name or not os.path.isfile(os.path.join(static_dir, en)):
            continue
        mm = re.search(r"\./" + re.escape(en) + r"(\?v=[^'\"`\s)]+)?", comp_s)
        by_name[en] = en + ((mm.group(1) or "") if mm else "")

    prio_names = [
        "main.js", "element-plus-lib.js", "btpanel-panel-business-components-lib.js",
        "vue-lib.js", "router.js", "panel-view-home.js",
    ]
    final_names = []
    for n in prio_names + list(extra_runtime) + [r[2:].split("?")[0] for r in main_refs] + [r[2:].split("?")[0] for r in router_static]:
        if n in by_name and n not in final_names and os.path.isfile(os.path.join(static_dir, n)):
            final_names.append(n)

    return [(n, by_name[n]) for n in final_names[:32]]


def patch_modulepreload():
    """在首页 head 注入首屏关键模块 modulepreload，把多级串行 import 瀑布变为并发下载。"""
    if not os.path.isfile(INDEX_HTML):
        return False
    s = strip_between(read_text(INDEX_HTML), PRELOAD_BEGIN, PRELOAD_END)
    items = _collect_preload_hrefs()
    if not items:
        return write_text_if_changed(INDEX_HTML, s)
    m = re.search(r'<script[^>]*src="([^"]*)index\.js\?v=', s)
    prefix = m.group(1) if m else "./static/js/"
    links = "".join(
        '<link rel="modulepreload" crossorigin href="' + prefix + rel + '">'
        for _n, rel in items
    )
    block = PRELOAD_BEGIN + links + PRELOAD_END
    m_tag = re.search(r'<script[^>]*src="[^"]*index\.js\?v=[^"]*"[^>]*></script>', s)
    if m_tag:
        s = s[:m_tag.end()] + block + s[m_tag.end():]
    elif "</head>" in s:
        s = s.replace("</head>", block + "</head>", 1)
    else:
        s += block
    return write_text_if_changed(INDEX_HTML, s)


def unpatch_modulepreload():
    if not os.path.isfile(INDEX_HTML):
        return False
    s = strip_between(read_text(INDEX_HTML), PRELOAD_BEGIN, PRELOAD_END)
    return write_text_if_changed(INDEX_HTML, s)


def _enable_bbr():
    """开启 TCP BBR 拥塞控制缓解跨境高延迟链路的丢包降速（失败静默，不影响菜单注入）。"""
    try:
        if os.name != "posix" or not os.path.isdir("/etc/sysctl.d"):
            return False
        cur = subprocess.check_output(
            ["sysctl", "-n", "net.ipv4.tcp_congestion_control"],
            stderr=subprocess.DEVNULL, timeout=5,
        ).decode("utf-8", "replace").strip()
        conf = "/etc/sysctl.d/99-kwaf-bbr.conf"
        conf_changed = write_text_if_changed(
            conf, "net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n"
        )
        if cur == "bbr" and not conf_changed:
            return False
        subprocess.run(["modprobe", "tcp_bbr"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        subprocess.run(
            ["sysctl", "-w", "net.core.default_qdisc=fq", "net.ipv4.tcp_congestion_control=bbr"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
        )
        return True
    except Exception:
        return False


def _clean_init_py(s):
    return re.sub(r"\n*" + re.escape(PY_ROUTE_BEGIN) + r".*?" + re.escape(PY_ROUTE_END) + r"\n*", "\n", s, flags=re.S)


def patch_init_py():
    anchor = "@app.route('/waf', methods=method_all)"
    s = _clean_init_py(read_text(INIT_PY))
    s = re.sub(r"\n*(" + re.escape(anchor) + r")", lambda m: m.group(1), s, count=1)
    if anchor not in s:
        raise RuntimeError("BTPanel/__init__.py 未找到 /waf 路由锚点")
    snippet = PY_ROUTE_SNIPPET.strip("\n")
    s = s.replace(anchor, snippet + "\n\n" + anchor, 1)
    # 先在内存中做语法编译校验，通过后才原子替换，杜绝写出损坏文件
    compile(s, INIT_PY, "exec")
    return write_text_if_changed(INIT_PY, s)


def unpatch_init_py():
    s = _clean_init_py(read_text(INIT_PY))
    compile(s, INIT_PY, "exec")
    return write_text_if_changed(INIT_PY, s)


def _log_menu(msg):
    try:
        log_dir = os.path.join(KWAF_HOME, "logs")
        os.makedirs(log_dir, exist_ok=True)
        with open(os.path.join(log_dir, "menu.log"), "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def _panel_local_url():
    port = "8888"
    pfile = os.path.join(PANEL, "data/port.pl")
    if os.path.isfile(pfile):
        port = read_text(pfile).strip() or "8888"
    scheme = "https" if os.path.isfile(os.path.join(PANEL, "data/ssl.pl")) else "http"
    auth_path = "/login"
    apath = os.path.join(PANEL, "data/admin_path.pl")
    if os.path.isfile(apath):
        auth_path = read_text(apath).strip() or "/login"
    if not auth_path.startswith("/"):
        auth_path = "/" + auth_path
    return "%s://127.0.0.1:%s%s" % (scheme, port, auth_path)


def _wait_panel_ready(timeout=25):
    url = _panel_local_url()
    ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    ctx = ssl._create_unverified_context() if url.startswith("https:") else None
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ua})
            with urllib.request.urlopen(req, timeout=4, context=ctx) as resp:
                body = resp.read(65536)
                if resp.status in (200, 301, 302) and len(body) > 500:
                    return True
        except urllib.error.HTTPError as e:
            if e.code in (200, 301, 302):
                return True
        except Exception:
            pass
        time.sleep(0.6)
    return False


def restart_panel():
    """规范重启面板并验证可访问；首次失败自动再重启一次，避免升级后卡在不可用状态。"""
    env = dict(os.environ)
    env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    for attempt in (1, 2):
        try:
            if os.path.isfile("/etc/init.d/bt"):
                subprocess.run(["/etc/init.d/bt", "restart"], timeout=90, check=False, cwd=PANEL, env=env)
            else:
                subprocess.run(["bt", "restart"], timeout=90, check=False, cwd=PANEL, env=env)
        except Exception as e:
            _log_menu("panel restart command error (attempt %d): %s" % (attempt, e))
        if _wait_panel_ready(timeout=25):
            _log_menu("panel healthy after restart (attempt %d)" % attempt)
            return True
        _log_menu("panel health check failed after restart attempt %d" % attempt)
    return False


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

    # menu_flag 的 ts 只在首次写入，避免无意义更新
    menu_changed = patch_menu_file(MENU_JSON)
    if os.path.isfile(LOCAL_MENU_JSON):
        menu_changed |= patch_menu_file(LOCAL_MENU_JSON)
    router_changed = patch_router()
    patch_svg_file(MAIN_JS, strict=True)
    patch_svg_file(MAIN_LEGACY_JS, strict=False)
    init_changed = patch_init_py()
    html_before = read_text(INDEX_HTML) if os.path.isfile(INDEX_HTML) else ""
    patch_boot_placeholder()
    bump_cache_versions()
    patch_modulepreload()
    _enable_bbr()
    html_changed = (read_text(INDEX_HTML) != html_before) if os.path.isfile(INDEX_HTML) else False
    sync_plugin_icon()

    os.makedirs(KWAF_HOME, exist_ok=True)
    self_dst = os.path.join(KWAF_HOME, "kwaf_menu.py")
    if os.path.abspath(__file__) != os.path.abspath(self_dst):
        def _rb(p):
            with open(p, "rb") as fh:
                return fh.read()
        if not os.path.isfile(self_dst) or _rb(self_dst) != _rb(__file__):
            shutil.copy2(os.path.abspath(__file__), self_dst)
            os.chmod(self_dst, 0o755)

    os.makedirs(KWAF_HOME, exist_ok=True)
    write_text_if_changed(MENU_FLAG, json.dumps({"enabled": True}))

    # 仅当服务端路由 / 菜单配置 / Jinja 首页模板实际变化时才重启面板；
    # 纯前端 JS 文件（router.js/main.js）由 Flask 每次请求从磁盘 send_file 读取，无需重启面板。
    if restart and (init_changed or menu_changed or html_changed):
        restart_panel()
    return True


def restore(restart=True):
    # 先撤下自愈保护开关，确保用户主动移除菜单后不会被看门狗自动恢复
    if os.path.isfile(MENU_FLAG):
        try:
            os.remove(MENU_FLAG)
        except Exception:
            pass
    menu_changed = False
    for p in (MENU_JSON, LOCAL_MENU_JSON):
        if os.path.isfile(p):
            menu_changed |= unpatch_menu_file(p)
    if os.path.isfile(ROUTER_JS):
        unpatch_router()
    for p in (MAIN_JS, MAIN_LEGACY_JS):
        if os.path.isfile(p):
            s = strip_between(read_text(p), SVG_BEGIN, SVG_END)
            write_text_if_changed(p, s)
    init_changed = unpatch_init_py() if os.path.isfile(INIT_PY) else False
    unpatch_boot_placeholder()
    unpatch_modulepreload()
    if restart and (init_changed or menu_changed):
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
