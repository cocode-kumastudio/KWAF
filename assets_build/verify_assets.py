import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "assets_build"
STATIC_DIR = ROOT / "plugin" / "kwaf" / "static"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    manifest = json.loads((BUILD_DIR / "manifest.json").read_text(encoding="utf-8"))
    sync = "--sync" in sys.argv
    errors = []
    for name, expected in manifest["assets"].items():
        src = BUILD_DIR / name
        dst = STATIC_DIR / name
        if not src.is_file():
            errors.append("missing build asset: " + name)
            continue
        actual_hash = digest(src)
        if actual_hash != expected["sha256"] or src.stat().st_size != expected["bytes"]:
            errors.append("build asset hash mismatch: " + name)
        if not dst.is_file():
            errors.append("missing static asset: " + name)
            continue
        if digest(dst) != actual_hash:
            if sync:
                shutil.copyfile(src, dst)
                print("synced " + name)
            else:
                errors.append("static asset out of sync: " + name)
    if errors:
        for e in errors:
            print("ERROR: " + e)
        return 1
    print("assets verified: " + str(len(manifest["assets"])) + " files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
