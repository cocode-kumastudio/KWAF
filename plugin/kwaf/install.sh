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

echo "KWAF plugin install success"
