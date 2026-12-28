#!/bin/bash
# KWAF 卸载脚本：先恢复 Nginx 原配置并交还 80/443 端口，再清理服务、菜单与文件
SCRIPT_TMP="/tmp/kwaf_uninstall_safe_$$.sh"
cat > "$SCRIPT_TMP" <<'EOF'
#!/bin/bash
sleep 2
systemctl stop kwafd.service 2>/dev/null || true
systemctl disable kwafd.service 2>/dev/null || true
if [ -f /www/server/kwaf/kwaf_menu.py ]; then
    python3 /www/server/kwaf/kwaf_menu.py restore || true
fi
rm -f /etc/systemd/system/kwafd.service
systemctl daemon-reload 2>/dev/null || true
rm -rf /www/server/panel/plugin/kwaf
rm -rf /www/server/kwaf
rm -rf /run/kwaf
rm -f /www/server/panel/vhost/nginx/00-kwaf-realip.conf
rm -f /usr/bin/kwaf
NGINX_BIN="/www/server/nginx/sbin/nginx"
if [ -x "$NGINX_BIN" ] && "$NGINX_BIN" -t 2>/dev/null; then
    "$NGINX_BIN" -s reload 2>/dev/null || true
fi
rm -f "$0"
EOF

if [ -S /run/kwaf/kwafd.sock ]; then
python3 - <<'PY' || true
import json, socket, http.client
class U(http.client.HTTPConnection):
    def __init__(self, p):
        super().__init__("localhost")
        self.p = p
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.p)
try:
    u = U("/run/kwaf/kwafd.sock")
    body = json.dumps({"clear_bans": True}).encode("utf-8")
    u.request("POST", "/api/protection/disable_all", body=body, headers={"Content-Type": "application/json"})
    r = u.getresponse()
    print("disable_all status:", r.status, r.read().decode("utf-8", "replace")[:200])
except Exception as e:
    print("disable_all error:", e)
PY
fi

chmod 700 "$SCRIPT_TMP"
nohup bash "$SCRIPT_TMP" >/tmp/kwaf_uninstall.log 2>&1 &
echo "KWAF uninstall started: Nginx restore requested, background cleanup running"
