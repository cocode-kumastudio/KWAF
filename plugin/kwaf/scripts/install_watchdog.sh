#!/usr/bin/env bash
# 安装/卸载 KWAF 外部看门狗（systemd timer 每 5 秒巡检；无 systemd 时回退 cron 每分钟巡检）
# 用法：bash install_watchdog.sh install | uninstall | status
set -u

ACTION="${1:-install}"
KWAF_HOME="/www/server/kwaf"
SERVICE_FILE="/etc/systemd/system/kwaf-watchdog.service"
TIMER_FILE="/etc/systemd/system/kwaf-watchdog.timer"
CRON_FILE="/etc/cron.d/kwaf-watchdog"
WATCHDOG_BIN="$KWAF_HOME/scripts/watchdog.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "请使用 root 权限运行 install_watchdog.sh" >&2
    exit 1
fi

case "$ACTION" in
    install)
        if [ ! -f "$WATCHDOG_BIN" ]; then
            echo "未找到 $WATCHDOG_BIN，请先安装插件脚本" >&2
            exit 1
        fi
        chmod 700 "$WATCHDOG_BIN"
        mkdir -p "$KWAF_HOME/data" "$KWAF_HOME/logs"

        # 强化主服务自动拉起与防 OOM 优先级（daemon-reload 后即生效，不重启业务）
        if [ -f /etc/systemd/system/kwafd.service ]; then
            if ! grep -q '^StartLimitIntervalSec=' /etc/systemd/system/kwafd.service; then
                sed -i '/^After=/a StartLimitIntervalSec=60\nStartLimitBurst=15' /etc/systemd/system/kwafd.service
            fi
            sed -i 's/^Restart=.*/Restart=always/' /etc/systemd/system/kwafd.service
            if grep -q '^RestartSec=' /etc/systemd/system/kwafd.service; then
                sed -i 's/^RestartSec=.*/RestartSec=2/' /etc/systemd/system/kwafd.service
            else
                sed -i '/^Restart=always/a RestartSec=2' /etc/systemd/system/kwafd.service
            fi
            if ! grep -q '^OOMScoreAdjust=' /etc/systemd/system/kwafd.service; then
                sed -i '/^RestartSec=/a OOMScoreAdjust=-500' /etc/systemd/system/kwafd.service
            fi
        fi

        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=KWAF External Watchdog (auto failover to Nginx)

[Service]
Type=oneshot
ExecStart=$WATCHDOG_BIN
TimeoutSec=45
Nice=10
EOF
            cat > "$TIMER_FILE" <<EOF
[Unit]
Description=KWAF Watchdog Timer (5s interval)

[Timer]
OnBootSec=25s
OnUnitActiveSec=5s
AccuracySec=1s
Unit=kwaf-watchdog.service

[Install]
WantedBy=timers.target
EOF
            rm -f "$CRON_FILE"
            systemctl daemon-reload
            systemctl enable --now kwaf-watchdog.timer >/dev/null 2>&1 || true
            systemctl restart kwaf-watchdog.timer >/dev/null 2>&1 || true
            echo "KWAF 外部看门狗已安装并启动（systemd timer，每 5 秒巡检）"
        else
            cat > "$CRON_FILE" <<EOF
* * * * * root $WATCHDOG_BIN >/dev/null 2>&1
EOF
            chmod 644 "$CRON_FILE"
            echo "当前环境未运行 systemd，已安装 cron 每分钟巡检看门狗"
        fi
        ;;

    uninstall)
        if command -v systemctl >/dev/null 2>&1; then
            systemctl disable --now kwaf-watchdog.timer >/dev/null 2>&1 || true
            systemctl stop kwaf-watchdog.service >/dev/null 2>&1 || true
        fi
        rm -f "$SERVICE_FILE" "$TIMER_FILE" "$CRON_FILE"
        if command -v systemctl >/dev/null 2>&1; then
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        rm -f /run/kwaf_watchdog_fail_count /run/kwaf_manual_restart /run/kwaf-watchdog.lock
        echo "KWAF 外部看门狗已卸载"
        ;;

    status)
        if command -v systemctl >/dev/null 2>&1; then
            systemctl is-active kwaf-watchdog.timer 2>/dev/null || true
        fi
        [ -f "$KWAF_HOME/data/watchdog_status.json" ] && cat "$KWAF_HOME/data/watchdog_status.json" && echo
        ;;

    *)
        echo "用法: $0 install|uninstall|status" >&2
        exit 1
        ;;
esac
