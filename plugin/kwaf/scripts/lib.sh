#!/bin/bash
# KWAF CLI 公共函数库（被 scripts/*.sh 引用，也可独立 source）

KWAF_HOME="/www/server/kwaf"
KWAF_SOCK="/run/kwaf/kwafd.sock"
KWAF_SVC="kwafd.service"
NGINX_BIN="/www/server/nginx/sbin/nginx"

if [ -t 1 ]; then
    C_RED='\033[31m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'
    C_CYAN='\033[36m'; C_BOLD='\033[1m'; C_RESET='\033[0m'
else
    C_RED=''; C_GREEN=''; C_YELLOW=''; C_CYAN=''; C_BOLD=''; C_RESET=''
fi

ok()   { echo -e "${C_GREEN}✔ $*${C_RESET}"; }
warn() { echo -e "${C_YELLOW}! $*${C_RESET}"; }
err()  { echo -e "${C_RED}✘ $*${C_RESET}"; }
info() { echo -e "${C_CYAN}» $*${C_RESET}"; }

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        err "请使用 root 权限运行（例如：sudo kwaf）"
        exit 1
    fi
}

# 通过本地 Unix Socket 调用 kwafd 管理接口（不依赖面板登录态与 curl）
# 用法：kwaf_api <GET|POST> <路径> [JSON请求体]
# 结果：全局变量 API_CODE（HTTP 状态码）与 API_BODY（响应 JSON 文本）
kwaf_api() {
    local method="$1" path="$2" body="${3:-}"
    local out
    out="$(python3 - "$KWAF_SOCK" "$method" "$path" "$body" <<'PY'
import sys, socket, http.client

sock_path, method, path, body = sys.argv[1:5]

class UDS(http.client.HTTPConnection):
    def __init__(self, p):
        super().__init__("localhost", timeout=150)
        self.p = p
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(150)
        self.sock.connect(self.p)

try:
    conn = UDS(sock_path)
    headers = {"Content-Type": "application/json"}
    conn.request(method, path, body=body.encode("utf-8") if body else None, headers=headers)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", "replace")
    sys.stdout.write("%d\n%s" % (resp.status, data))
except Exception as e:
    sys.stdout.write("0\n{\"ok\":false,\"error\":\"无法连接 KWAF 守护进程: %s\"}" % str(e).replace('"', "'"))
PY
)"
    API_CODE="${out%%$'\n'*}"
    API_BODY="${out#*$'\n'}"
}

# 从 API_BODY（JSON）里提取字段值
json_get() {
    python3 -c '
import sys, json
try:
    d = json.loads(sys.stdin.read())
except Exception:
    print(""); sys.exit(0)
for k in sys.argv[1:]:
    if isinstance(d, dict):
        d = d.get(k, "")
    else:
        d = ""; break
if isinstance(d, bool):
    print("true" if d else "false")
elif d is None:
    print("")
else:
    print(d)
' "$@"
}

press_enter() {
    # 非交互环境（管道/无人值守调用）下不等待按键
    if [ -t 0 ]; then
        echo
        read -r -p "按回车键返回..." _ || true
    fi
}
