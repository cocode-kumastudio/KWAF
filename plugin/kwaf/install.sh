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
    for sf in "$PLUGIN_DIR"/scripts/*.py; do
        if [ -f "$sf" ]; then cp -f "$sf" "$KWAF_HOME/scripts/"; fi
    done
    chmod 700 "$KWAF_HOME/scripts" "$KWAF_HOME"/scripts/*.sh
    chmod 700 "$KWAF_HOME"/scripts/*.py 2>/dev/null || true
    ln -sf "$KWAF_HOME/kwaf.sh" /usr/bin/kwaf
    chmod 755 /usr/bin/kwaf 2>/dev/null || true
    echo "CLI installed: type 'kwaf' in terminal to open menu"
fi

# 安装开源社区规则（国内 CMS 高危专杀，规则全明文公开；已存在的同名文件不覆盖，保留用户自定义修改）
if [ -d "$PLUGIN_DIR/rules/community" ]; then
    mkdir -p "$KWAF_HOME/rules/custom"
    for f in "$PLUGIN_DIR"/rules/community/*.conf; do
        [ -f "$f" ] || continue
        base="$(basename "$f")"
        if [ ! -f "$KWAF_HOME/rules/custom/$base" ]; then
            cp -f "$f" "$KWAF_HOME/rules/custom/$base"
            chmod 644 "$KWAF_HOME/rules/custom/$base"
        fi
    done
fi

# 安装并启动外部看门狗（每 5 秒巡检，异常自动交还 80/443 给 Nginx）
if [ -f "$KWAF_HOME/scripts/install_watchdog.sh" ]; then
    bash "$KWAF_HOME/scripts/install_watchdog.sh" install || true
fi

echo "KWAF plugin install success"
