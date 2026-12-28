#!/bin/bash
set -e
PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
KWAF_HOME="/www/server/kwaf"

mkdir -p "$KWAF_HOME/rules/custom" "$KWAF_HOME/data" "$KWAF_HOME/logs" "$KWAF_HOME/backups"
chmod 700 "$KWAF_HOME"

if [ -f /etc/systemd/system/kwafd.service ]; then
    systemctl daemon-reload
    systemctl enable kwafd.service >/dev/null 2>&1 || true
    systemctl start kwafd.service || true
fi

if [ -f "$PLUGIN_DIR/kwaf_menu.py" ]; then
    cp -f "$PLUGIN_DIR/kwaf_menu.py" "$KWAF_HOME/kwaf_menu.py"
    chmod 755 "$KWAF_HOME/kwaf_menu.py"
    python3 "$KWAF_HOME/kwaf_menu.py" apply || true
fi

# 安装终端管理命令 kwaf（类似宝塔 bt：/usr/bin/kwaf -> /www/server/kwaf/kwaf.sh）
if [ -f "$PLUGIN_DIR/kwaf.sh" ]; then
    cp -f "$PLUGIN_DIR/kwaf.sh" "$KWAF_HOME/kwaf.sh"
    chmod 700 "$KWAF_HOME/kwaf.sh"
    mkdir -p "$KWAF_HOME/scripts"
    cp -f "$PLUGIN_DIR"/scripts/*.sh "$KWAF_HOME/scripts/"
    chmod 700 "$KWAF_HOME/scripts" "$KWAF_HOME"/scripts/*.sh
    ln -sf "$KWAF_HOME/kwaf.sh" /usr/bin/kwaf
    chmod 755 /usr/bin/kwaf 2>/dev/null || true
    echo "CLI installed: type 'kwaf' in terminal to open menu"
fi

echo "KWAF plugin install success"
