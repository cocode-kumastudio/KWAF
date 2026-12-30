#!/usr/bin/env python3
"""构建符合宝塔第三方插件导入规范的 zip 包。

包内顶层目录固定为 kwaf/，包含 info.json、install.sh、uninstall.sh、kwaf_main.py、
kwaf_ui.html、kwaf_menu.py、kwaf.sh、icon.svg、scripts/、rules/、static/、templates/，
可选打入对应 CPU 架构的 kwafd 预编译静态二进制（位于 kwaf/kwafd，权限 0755）。

zip 元数据显式写入 Unix 权限与固定时间戳（支持 SOURCE_DATE_EPOCH），跨平台构建结果可复现。
"""
import argparse
import json
import os
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SRC = ROOT / "plugin" / "kwaf"
REQUIRED_ENTRIES = (
    "kwaf/info.json",
    "kwaf/install.sh",
    "kwaf/uninstall.sh",
    "kwaf/kwaf_main.py",
    "kwaf/kwaf_ui.html",
    "kwaf/kwaf_menu.py",
    "kwaf/kwaf.sh",
    "kwaf/icon.svg",
)

EXCLUDED_NAMES = {"__pycache__", ".DS_Store", "kwafd"}
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".bak")


def should_include(p: Path) -> bool:
    rel_parts = p.relative_to(PLUGIN_SRC).parts
    for part in rel_parts:
        if part in EXCLUDED_NAMES or part.endswith(".bak"):
            return False
    if p.name.endswith(EXCLUDED_SUFFIXES):
        return False
    return p.is_file()


def unix_mode_for(rel_name: str) -> int:
    if rel_name == "kwaf/kwafd" or rel_name.endswith(".sh") or rel_name.endswith("kwaf_menu.py"):
        return 0o100755
    if rel_name.startswith("kwaf/scripts/") and rel_name.endswith(".py"):
        return 0o100755
    return 0o100644


def build_zip(out_path: Path, kwafd_bin: Path = None, arch: str = "none") -> dict:
    info = json.loads((PLUGIN_SRC / "info.json").read_text(encoding="utf-8"))
    version = str(info.get("versions", "")).strip()
    if not version:
        raise SystemExit("plugin/kwaf/info.json 缺少 versions")

    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0") or 0)
    if epoch >= 315532800:
        import datetime
        dt = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
        date_time = (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)
    else:
        date_time = (2026, 1, 1, 0, 0, 0)

    entries = []
    for p in sorted(PLUGIN_SRC.rglob("*")):
        if should_include(p):
            rel = "kwaf/" + p.relative_to(PLUGIN_SRC).as_posix()
            entries.append((rel, p.read_bytes()))
    if kwafd_bin is not None:
        data = kwafd_bin.read_bytes()
        if data[:4] != b"\x7fELF":
            raise SystemExit("指定 kwafd 文件不是 ELF 二进制：%s" % kwafd_bin)
        entries.append(("kwaf/kwafd", data))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(str(out_path), "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for rel, data in sorted(entries, key=lambda x: x[0]):
            zi = zipfile.ZipInfo(filename=rel, date_time=date_time)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3  # Unix
            zi.external_attr = (unix_mode_for(rel) << 16) | 0o20
            z.writestr(zi, data)

    # 自检包结构与权限
    with zipfile.ZipFile(str(out_path), "r") as z:
        names = set(z.namelist())
        missing = [n for n in REQUIRED_ENTRIES if n not in names]
        if missing:
            raise SystemExit("生成的 zip 缺少必要文件: %r" % missing)
        for rel, _ in entries:
            mode = (z.getinfo(rel).external_attr >> 16) & 0o777
            expected = 0o755 if unix_mode_for(rel) == 0o100755 else 0o644
            if mode != expected:
                raise SystemExit("zip 内权限不正确 %s: %o (期望 %o)" % (rel, mode, expected))
        zi_info = json.loads(z.read("kwaf/info.json").decode("utf-8"))
        if zi_info["versions"] != version:
            raise SystemExit("zip 内版本不一致")
        has_bin = "kwaf/kwafd" in names
        if kwafd_bin is not None and not has_bin:
            raise SystemExit("未打入 kwafd 二进制")

    return {
        "out": str(out_path),
        "version": version,
        "arch": arch,
        "entries": len(entries),
        "bundled_kwafd": kwafd_bin is not None,
        "size_bytes": out_path.stat().st_size,
    }


def main():
    ap = argparse.ArgumentParser(description="构建宝塔 KWAF 第三方插件 zip")
    ap.add_argument("--kwafd", default="", help="可选：预编译 kwafd ELF 路径，打入 kwaf/kwafd")
    ap.add_argument("--arch", default="none", help="架构标签（amd64 / arm64 / none）")
    ap.add_argument("--out", required=True, help="输出 zip 路径")
    ap.add_argument("--self-test", action="store_true", help="仅自检已有 zip 后退出")
    args = ap.parse_args()
    out = Path(args.out).resolve()

    if args.self_test:
        with zipfile.ZipFile(str(out), "r") as z:
            names = set(z.namelist())
            for req in REQUIRED_ENTRIES:
                assert req in names, "missing " + req
        print("zip self-test OK:", out)
        return

    kwafd_bin = Path(args.kwafd).resolve() if args.kwafd else None
    if kwafd_bin is not None and not kwafd_bin.is_file():
        raise SystemExit("kwafd 文件不存在：" + str(kwafd_bin))
    res = build_zip(out, kwafd_bin, args.arch)
    print(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
