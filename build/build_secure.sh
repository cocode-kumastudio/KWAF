#!/usr/bin/env bash
# KWAF 商业防逆向安全构建脚本
# 优先使用 garble（-literals -tiny）混淆字符串字面量、包路径、类型名与符号表；
# 不可用时自动回退到 -trimpath -ldflags="-s -w -buildid=" 的标准剥离构建（可用 REQUIRE_GARBLE=1 强制要求 garble）。
#
# 用法：
#   bash build/build_secure.sh                                  # 默认构建 linux/amd64 到 build/dist/kwafd
#   OUTPUT=/tmp/kwafd-custom bash build/build_secure.sh         # 指定输出路径
#   GOOS=linux GOARCH=arm64 bash build/build_secure.sh          # 交叉编译 ARM64
#   INSTALL_GARBLE=1 bash build/build_secure.sh                 # 本机无 garble 时自动安装兼容版本
#   REQUIRE_GARBLE=1 bash build/build_secure.sh                 # 强制要求 garble，缺失则报错退出（防误发未混淆版本）
#   REQUIRE_GARBLE=1 NO_LITERALS=1 bash build/build_secure.sh   # 若目标环境对字面量加密有兼容问题可关闭字面量混淆
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GOOS_VAL="${GOOS:-linux}"
GOARCH_VAL="${GOARCH:-amd64}"
VERSION="$(python3 -c "import json;print(json.load(open('plugin/kwaf/info.json',encoding='utf-8'))['versions'])" 2>/dev/null || python -c "import json;print(json.load(open('plugin/kwaf/info.json',encoding='utf-8'))['versions'])")"
OUTPUT="${OUTPUT:-$ROOT_DIR/build/dist/kwafd-linux-${GOARCH_VAL}}"
REQUIRE_GARBLE="${REQUIRE_GARBLE:-0}"
INSTALL_GARBLE="${INSTALL_GARBLE:-0}"
NO_LITERALS="${NO_LITERALS:-0}"

mkdir -p "$(dirname "$OUTPUT")"

# 选择兼容当前 Go 工具链的 garble 版本（garble 与 Go 大版本强绑定）
detect_garble_version() {
  if [ -n "${GARBLE_VERSION:-}" ]; then
    echo "$GARBLE_VERSION"
    return
  fi
  local gv gmajor gmin
  gv="$(go version | awk '{print $3}')"
  gmajor="$(echo "$gv" | sed -E 's/go([0-9]+)\.([0-9]+).*/\1/')"
  gmin="$(echo "$gv" | sed -E 's/go([0-9]+)\.([0-9]+).*/\2/')"
  if [ "$gmajor" = "1" ] && [ "$gmin" -ge 24 ]; then
    echo "v0.15.0"
  else
    # Go 1.23.x 对应 garble v0.14.x
    echo "v0.14.2"
  fi
}

USE_GARBLE=0
if [ "${NO_GARBLE:-0}" != "1" ] && command -v garble >/dev/null 2>&1; then
  USE_GARBLE=1
elif [ "${NO_GARBLE:-0}" != "1" ] && [ "$INSTALL_GARBLE" = "1" ]; then
  GV="$(detect_garble_version)"
  echo "[build_secure] 正在安装 garble ${GV} ..."
  GOBIN="${GOBIN:-$(go env GOPATH)/bin}" go install "mvdan.cc/garble@${GV}"
  GARBLE_BIN="${GOBIN:-$(go env GOPATH)/bin}/garble"
  if [ -x "$GARBLE_BIN" ]; then
    export PATH="$(dirname "$GARBLE_BIN"):$PATH"
    USE_GARBLE=1
  fi
fi

if [ "$USE_GARBLE" = "0" ] && [ "$REQUIRE_GARBLE" = "1" ]; then
  echo "[build_secure] 错误：未找到 garble 且 REQUIRE_GARBLE=1。请先执行 INSTALL_GARBLE=1 安装后再构建。" >&2
  exit 1
fi

echo "[build_secure] 版本: ${VERSION}  目标: ${GOOS_VAL}/${GOARCH_VAL}  输出: ${OUTPUT}"

LDFLAGS="-s -w -buildid="
cd "$ROOT_DIR/kwafd"

if [ "$USE_GARBLE" = "1" ]; then
  GFLAGS=(-literals -tiny)
  if [ "$NO_LITERALS" = "1" ]; then
    GFLAGS=(-tiny)
  fi
  echo "[build_secure] 使用 garble ${GFLAGS[*]} 混淆构建（关闭 cgo、去除路径与构建 ID）"
  CGO_ENABLED=0 garble "${GFLAGS[@]}" build \
    -trimpath \
    -ldflags="$LDFLAGS" \
    -o "$OUTPUT" \
    .
else
  echo "[build_secure] 回退使用 go build -trimpath -ldflags 标准剥离构建（未做字面量混淆）"
  CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="$LDFLAGS" \
    -o "$OUTPUT" \
    .
fi

chmod 0755 "$OUTPUT"
if command -v sha256sum >/dev/null 2>&1; then
  SHA256="$(sha256sum "$OUTPUT" | awk '{print $1}')"
else
  SHA256="$(shasum -a 256 "$OUTPUT" | awk '{print $1}')"
fi

echo "[build_secure] 构建完成：$OUTPUT"
echo "[build_secure] SHA-256：$SHA256"
if command -v file >/dev/null 2>&1; then
  file "$OUTPUT" || true
fi
