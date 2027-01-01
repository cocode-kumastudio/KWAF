#!/usr/bin/env python3
"""提取 plugin/kwaf/kwaf_ui.html 内联 <script> 用 node --check 做语法校验，并核对关键 DOM id 存在。"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "plugin" / "kwaf" / "kwaf_ui.html").read_text(encoding="utf-8")

REQUIRED_IDS = [
    "pane-fp", "excBody", "exceptionModal", "excScope", "excRuleId", "excHost",
    "excUri", "excParam", "siteTuningModal", "stTuneName", "stTuneTimeout", "stTuneStack",
    "cfgBodyLimitAction", "cfgUpstreamHeaderTimeoutSec", "cfgShadowEnabled", "cfgShadowRuleIDs",
    "cfgShadowAutoPromoteHours", "cfgMetricsListen", "vpShadow", "shadowBody", "shadowSummary",
    "latencyChart", "latSummary", "mirrorSiteSelect", "mirrorSummary", "masterNodesBody",
    "pluginUpdateModal", "verPillBtn", "verPillDot", "kwafUpdCurVer", "kwafUpdLatestVer",
    "kwafUpdTargetTag", "btnKwafUpdCheck", "btnKwafSelfUpdate", "kwafUpdStatusLine", "kwafUpdLogBox",
    "cripcCard", "cripcEnabled", "cripcProfile", "cripcSyncInterval", "cripcStatusLine", "cripcStatsRow", "cripcHitsBody", "cripcLookupIp", "cripcLookupResult",
    "cripcReportCard", "cripcReportEnabled", "cripcReportInterval", "cripcReportStatusLine", "cripcReportStatsRow", "cripcReportPendingBody", "cripcReportHistoryBody", "btnCripReportRevoke",
]

REQUIRED_UI_MARKERS = [
    "@media(max-width:760px)",
    "@media(prefers-reduced-motion:reduce)",
    "scrollbar-gutter:stable",
    "overscroll-behavior-x:contain",
    'id="statusDetailBody"',
    "保存影响预览",
]
missing_markers = [m for m in REQUIRED_UI_MARKERS if m not in HTML]
if missing_markers:
    print("Missing UI/responsive markers:", missing_markers)
    sys.exit(1)

missing = [i for i in REQUIRED_IDS if ('id="%s"' % i) not in HTML]
if missing:
    print("Missing DOM ids in kwaf_ui.html:", missing)
    sys.exit(1)

scripts = re.findall(r"<script>(.*?)</script>", HTML, re.S)
if not scripts:
    print("No inline scripts found in kwaf_ui.html")
    sys.exit(1)

node = shutil.which("node")
bash_bin = shutil.which("bash")


def run_node_check(tmp_path):
    """返回 (returncode, stderr)；node 完全无法启动时返回 (None, reason)。"""
    attempts = []
    if node:
        attempts.append([node, "--check", tmp_path])
    attempts.append(["node", "--check", tmp_path])
    if bash_bin:
        escaped = tmp_path.replace("\\", "/")
        if len(escaped) >= 3 and escaped[1:3] == ":/":
            escaped = "/" + escaped[0].lower() + escaped[2:]
        attempts.append([bash_bin, "-lc", 'node --check "$1"', "kwaf-js-check", escaped])
    last_err = "node unavailable"
    for cmd in attempts:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True)
            return r.returncode, (r.stderr or "") + (r.stdout or "")
        except (OSError, subprocess.SubprocessError) as exc:
            last_err = str(exc)
            continue
    return None, last_err


for i, s in enumerate(scripts):
    clean = (s.replace("__KWAF_CSRF__", "testtoken")
              .replace("__KWAF_THEME_JSON__", "{}")
              .replace("__KWAF_VERSION__", "26.4.0"))
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(clean)
        tmp = f.name
    try:
        rc, err = run_node_check(tmp)
        if rc is None:
            print("node 无法在当前环境执行，跳过 node --check（DOM id 检查已通过）：" + err)
            sys.exit(0)
        if rc != 0:
            print("Inline script #%d syntax error:\n%s" % (i, err[:2000]))
            sys.exit(1)
    finally:
        Path(tmp).unlink(missing_ok=True)

print("kwaf_ui.html inline JS syntax and DOM id checks passed (%d scripts)" % len(scripts))
