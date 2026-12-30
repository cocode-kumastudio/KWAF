#!/bin/bash
# KWAF 宝塔插件安装脚本（兼容宝塔第三方插件 zip 导入安装与 root install.sh 在线安装两种路径）
# 若插件包内自带预编译二进制 kwaf/kwafd，会自动安装到 /www/server/kwaf/kwafd 并配置 systemd 服务。
set -e
PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
KWAF_HOME="/www/server/kwaf"
CRS_DIR="$KWAF_HOME/crs"
SERVICE_UNIT="/etc/systemd/system/kwafd.service"
HAS_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    HAS_SYSTEMD=1
fi

say()  { echo "[KWAF install] $*"; }
warn() { echo "[KWAF install][WARN] $*" >&2; }

mkdir -p "$KWAF_HOME/rules/custom" "$KWAF_HOME/data" "$KWAF_HOME/logs" "$KWAF_HOME/backups"
chmod 700 "$KWAF_HOME"

# 1. 同步终端命令、脚本与菜单脚本
if [ -f "$PLUGIN_DIR/kwaf_menu.py" ]; then
    cp -f "$PLUGIN_DIR/kwaf_menu.py" "$KWAF_HOME/kwaf_menu.py"
    chmod 755 "$KWAF_HOME/kwaf_menu.py"
fi
if [ -f "$PLUGIN_DIR/kwaf.sh" ]; then
    cp -f "$PLUGIN_DIR/kwaf.sh" "$KWAF_HOME/kwaf.sh"
    chmod 700 "$KWAF_HOME/kwaf.sh"
    mkdir -p "$KWAF_HOME/scripts"
    cp -f "$PLUGIN_DIR"/scripts/*.sh "$KWAF_HOME/scripts/" 2>/dev/null || true
    for sf in "$PLUGIN_DIR"/scripts/*.py; do
        if [ -f "$sf" ]; then cp -f "$sf" "$KWAF_HOME/scripts/"; fi
    done
    chmod 700 "$KWAF_HOME/scripts" "$KWAF_HOME"/scripts/*.sh 2>/dev/null || true
    chmod 700 "$KWAF_HOME"/scripts/*.py 2>/dev/null || true
    ln -sf "$KWAF_HOME/kwaf.sh" /usr/bin/kwaf || true
    chmod 755 /usr/bin/kwaf 2>/dev/null || true
    say "CLI installed: type 'kwaf' in terminal to open menu"
fi

# 2. 安装开源社区规则（规则全明文公开；已存在的同名文件不覆盖，保留用户自定义修改）
if [ -d "$PLUGIN_DIR/rules/community" ]; then
    for f in "$PLUGIN_DIR"/rules/community/*.conf; do
        [ -f "$f" ] || continue
        base="$(basename "$f")"
        if [ ! -f "$KWAF_HOME/rules/custom/$base" ]; then
            cp -f "$f" "$KWAF_HOME/rules/custom/$base"
            chmod 644 "$KWAF_HOME/rules/custom/$base"
        fi
    done
fi

# 3. 若插件 zip 内自带预编译 kwafd 二进制，原子安装到核心目录
BIN_UPDATED=0
if [ -f "$PLUGIN_DIR/kwafd" ]; then
    if head -c 4 "$PLUGIN_DIR/kwafd" 2>/dev/null | grep -q "ELF"; then
        chmod 755 "$PLUGIN_DIR/kwafd" 2>/dev/null || true
        NEW_SHA="$(sha256sum "$PLUGIN_DIR/kwafd" 2>/dev/null | awk '{print $1}')"
        OLD_SHA=""
        [ -f "$KWAF_HOME/kwafd" ] && OLD_SHA="$(sha256sum "$KWAF_HOME/kwafd" 2>/dev/null | awk '{print $1}')"
        if [ "$NEW_SHA" != "$OLD_SHA" ] || [ -z "$OLD_SHA" ]; then
            if [ -f "$KWAF_HOME/kwafd" ]; then
                cp -a "$KWAF_HOME/kwafd" "$KWAF_HOME/kwafd.bak.$(date +%Y%m%d%H%M%S)" || true
            fi
            install -m 755 "$PLUGIN_DIR/kwafd" "$KWAF_HOME/kwafd.new"
            mv -f "$KWAF_HOME/kwafd.new" "$KWAF_HOME/kwafd"
            BIN_UPDATED=1
            say "已安装插件包内置 kwafd 核心二进制（$("$KWAF_HOME/kwafd" --version 2>/dev/null || echo unknown)）"
        fi
    else
        warn "插件目录中的 kwafd 不是有效的 Linux ELF 文件，已跳过二进制安装"
    fi
fi

# 4. 配置 systemd 服务单元（不存在时创建）
if [ "$HAS_SYSTEMD" -eq 1 ] && [ ! -f "$SERVICE_UNIT" ] && [ -f "$KWAF_HOME/kwafd" ]; then
    cat > "$SERVICE_UNIT" <<EOF
[Unit]
Description=KWAF Core WAF Service
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=15

[Service]
Type=simple
ExecStart=$KWAF_HOME/kwafd
Restart=always
RestartSec=2
OOMScoreAdjust=-500
LimitNOFILE=65535
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
    say "已创建 systemd 服务 $SERVICE_UNIT"
fi

# 5. 首次通过宝塔导入安装时拉取 OWASP CRS 4.18.0 规则库（失败不中止，可稍后在面板在线更新）
if [ ! -f "$CRS_DIR/rules/REQUEST-901-INITIALIZATION.conf" ]; then
    say "首次安装未检测到 OWASP CRS 规则库，正在下载 CRS v4.18.0 ..."
    TMP_CRS="$(mktemp -d /tmp/kwaf_crs_boot.XXXXXX)"
    CRS_OK=0
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 180 -sS -o "$TMP_CRS/crs.tar.gz" "https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.18.0.tar.gz" && CRS_OK=1 || true
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -t 2 -O "$TMP_CRS/crs.tar.gz" "https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.18.0.tar.gz" && CRS_OK=1 || true
    fi
    if [ "$CRS_OK" -eq 1 ] && mkdir -p "$TMP_CRS/unpack" && tar -xzf "$TMP_CRS/crs.tar.gz" -C "$TMP_CRS/unpack" --strip-components=1 2>/dev/null; then
        mkdir -p "$CRS_DIR"
        cp -a "$TMP_CRS/unpack/." "$CRS_DIR/"
        [ -f "$CRS_DIR/crs-setup.conf" ] || cp "$CRS_DIR/crs-setup.conf.example" "$CRS_DIR/crs-setup.conf" 2>/dev/null || true
        chmod -R a+rX "$CRS_DIR" || true
        say "OWASP CRS 4.18.0 规则库初始化完成"
    else
        warn "CRS 自动下载未完成（网络受限时可稍后重跑官方 install.sh，或在面板「设置」使用 CRS 在线更新补齐）"
    fi
    rm -rf "$TMP_CRS"
fi

# 6. 启动 / 重启核心服务
if [ "$HAS_SYSTEMD" -eq 1 ] && [ -f "$SERVICE_UNIT" ]; then
    systemctl daemon-reload || true
    systemctl enable kwafd.service >/dev/null 2>&1 || true
    if [ "$BIN_UPDATED" -eq 1 ] && systemctl is-active --quiet kwafd.service 2>/dev/null; then
        systemctl restart kwafd.service || warn "kwafd 重启未成功，请执行 journalctl -u kwafd -n 50 查看原因"
    else
        systemctl start kwafd.service || warn "kwafd 启动未成功，请检查是否已完成 CRS 规则库初始化"
    fi
elif [ -x "$KWAF_HOME/kwafd" ] && [ ! -S /run/kwaf/kwafd.sock ]; then
    say "当前环境未检测到 systemd，使用后台直启方式拉起 kwafd"
    mkdir -p /run/kwaf
    nohup "$KWAF_HOME/kwafd" >>"$KWAF_HOME/logs/kwafd.out" 2>&1 &
fi

# 7. 应用左侧菜单与外部看门狗
if [ -f "$KWAF_HOME/kwaf_menu.py" ]; then
    python3 "$KWAF_HOME/kwaf_menu.py" apply || true
fi
if [ -f "$KWAF_HOME/scripts/install_watchdog.sh" ]; then
    bash "$KWAF_HOME/scripts/install_watchdog.sh" install || true
fi

echo "KWAF plugin install success"
