#!/usr/bin/env bash
# KWAF 构建脚本：默认使用「非混淆可复现构建」（开源透明、可自行验证哈希一致性）；
# 如有闭源二次分发需求，可显式设置 GARBLE=1 启用 garble 字面量与符号混淆。
#
# 默认可复现参数：CGO_ENABLED=0 + -trimpath + -buildvcs=false + -ldflags="-s -w -buildid="
# 在相同 Go 版本与源码 commit 下，不同机器两次编译产物的 SHA-256 完全一致。
#
# 用法：
#   bash build/build_secure.sh                                  # 默认可复现构建 linux/amd64 到 build/dist/kwafd-linux-amd64
#   OUTPUT=/tmp/kwafd-custom bash build/build_secure.sh         # 指定输出路径
#   GOOS=linux GOARCH=arm64 bash build/build_secure.sh          # 交叉编译 ARM64
#   GARBLE=1 INSTALL_GARBLE=1 bash build/build_secure.sh        # 可选：garble 混淆构建（仅特殊分发场景使用）
#   REQUIRE_GARBLE=1 GARBLE=1 INSTALL_GARBLE=1 bash build/build_secure.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GOOS_VAL="${GOOS:-linux}"
GOARCH_VAL="${GOARCH:-amd64}"
PY_BIN="$(command -v python3 || command -v python)"
VERSION="$("$PY_BIN" -c "import json;print(json.load(open('plugin/kwaf/info.json',encoding='utf-8'))['versions'])" 2>/dev/null || echo "dev")"
OUTPUT="${OUTPUT:-$ROOT_DIR/build/dist/kwafd-linux-${GOARCH_VAL}}"
REQUIRE_GARBLE="${REQUIRE_GARBLE:-0}"
INSTALL_GARBLE="${INSTALL_GARBLE:-0}"
NO_LITERALS="${NO_LITERALS:-0}"
WANT_GARBLE="${GARBLE:-0}"
if [ "$REQUIRE_GARBLE" = "1" ] || [ "$INSTALL_GARBLE" = "1" ]; then
  WANT_GARBLE=1
fi

mkdir -p "$(dirname "$OUTPUT")"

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
    echo "v0.14.2"
  fi
}

USE_GARBLE=0
if [ "${NO_GARBLE:-0}" != "1" ] && [ "$WANT_GARBLE" = "1" ]; then
  if command -v garble >/dev/null 2>&1; then
    USE_GARBLE=1
  elif [ "$INSTALL_GARBLE" = "1" ]; then
    GV="$(detect_garble_version)"
    echo "[build] 正在安装 garble ${GV} ..."
    GOBIN="${GOBIN:-$(go env GOPATH)/bin}" go install "mvdan.cc/garble@${GV}"
    GARBLE_BIN="${GOBIN:-$(go env GOPATH)/bin}/garble"
    if [ -x "$GARBLE_BIN" ]; then
      export PATH="$(dirname "$GARBLE_BIN"):$PATH"
      USE_GARBLE=1
    fi
  fi
fi

if [ "$USE_GARBLE" = "0" ] && [ "$REQUIRE_GARBLE" = "1" ]; then
  echo "[build] 错误：未找到 garble 且 REQUIRE_GARBLE=1。" >&2
  exit 1
fi

LDFLAGS="-s -w -buildid="
cd "$ROOT_DIR/kwafd"

if [ "$USE_GARBLE" = "1" ]; then
  GFLAGS=(-literals -tiny)
  if [ "$NO_LITERALS" = "1" ]; then
    GFLAGS=(-tiny)
  fi
  echo "[build] 版本: ${VERSION}  目标: ${GOOS_VAL}/${GOARCH_VAL}  模式: garble 混淆（非官方默认发布模式）"
  CGO_ENABLED=0 garble "${GFLAGS[@]}" build \
    -trimpath -buildvcs=false \
    -ldflags="$LDFLAGS" \
    -o "$OUTPUT" \
    .
else
  echo "[build] 版本: ${VERSION}  目标: ${GOOS_VAL}/${GOARCH_VAL}  模式: 非混淆可复现构建（源码可直接审计与复现校验）"
  CGO_ENABLED=0 go build \
    -trimpath -buildvcs=false \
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

echo "[build] 构建完成：$OUTPUT"
echo "[build] Go 工具链：$(go version)"
echo "[build] SHA-256：$SHA256"
