import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    errors = []
    info = json.loads((ROOT / "plugin" / "kwaf" / "info.json").read_text(encoding="utf-8"))
    version = info.get("versions", "").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        errors.append("invalid versions in info.json: " + version)

    types_src = (ROOT / "kwafd" / "types.go").read_text(encoding="utf-8")
    m = re.search(r'KWAFDVersion\s*=\s*"([^"]+)"', types_src)
    if not m or m.group(1) != version:
        errors.append("kwafd/types.go KWAFDVersion mismatch: " + (m.group(1) if m else "missing"))

    ui_src = (ROOT / "plugin" / "kwaf" / "kwaf_ui.html").read_text(encoding="utf-8")
    if "v__KWAF_VERSION__" not in ui_src or "?v=__KWAF_VERSION__" not in ui_src:
        errors.append("kwaf_ui.html missing version placeholder")
    if "window.KWAF_ASSET_VER = '__KWAF_VERSION__'" not in ui_src:
        errors.append("kwaf_ui.html missing asset version injection")
    if re.search(r"v\d+\.\d+\.\d+|\?v=\d+\.\d+\.\d+", ui_src):
        errors.append("kwaf_ui.html contains hardcoded version")

    loader_src = (ROOT / "plugin" / "kwaf" / "static" / "asset_loader.js").read_text(encoding="utf-8")
    if "window.KWAF_ASSET_VER" not in loader_src:
        errors.append("asset_loader.js missing runtime version")

    main_src = (ROOT / "plugin" / "kwaf" / "kwaf_main.py").read_text(encoding="utf-8")
    if '__KWAF_VERSION__", version' not in main_src:
        errors.append("kwaf_main.py missing version injection")

    if errors:
        for e in errors:
            print("ERROR: " + e)
        return 1
    print("version verified: " + version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
