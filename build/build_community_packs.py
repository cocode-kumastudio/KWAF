#!/usr/bin/env python3
"""社区规则包 CI 验证、Ed25519 签名打包与发布索引生成工具。

用法：
  # 仅做规范校验 + Coraza 正/反样本回放测试（PR CI 使用，无需任何密钥）
  python build/build_community_packs.py --verify-only

  # 使用 Ed25519 私钥签名并生成 KWPK2 包 + index.json + vendor_public.key
  python build/build_community_packs.py --kwafd /path/to/kwafd --priv-file /path/priv.key --out dist-rulepacks
  KWAF_PACK_ED25519_PRIVATE_KEY='<base64>' python build/build_community_packs.py \
      --kwafd /path/to/kwafd --priv-env KWAF_PACK_ED25519_PRIVATE_KEY --out dist-rulepacks
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CP_DIR = ROOT / "community-rulepacks"


def run(cmd, cwd=None, check=True):
    r = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError("命令失败 %s\nstdout:\n%s\nstderr:\n%s" % (cmd, r.stdout, r.stderr))
    return r


def verify_structure():
    if not CP_DIR.is_dir():
        raise SystemExit("缺少 community-rulepacks 目录")
    found = []
    for d in sorted(CP_DIR.iterdir()):
        if not d.is_dir() or d.name == "keys" or d.name.startswith("."):
            continue
        pf = d / "pack.json"
        if not pf.is_file():
            continue
        sf = d / "samples.json"
        if not sf.is_file():
            raise SystemExit("%s 缺少 samples.json" % d.name)
        pack = json.loads(pf.read_text(encoding="utf-8"))
        samples = json.loads(sf.read_text(encoding="utf-8"))
        if not str(pack.get("name", "")).strip():
            raise SystemExit("%s pack.json 缺少 name" % d.name)
        patches = pack.get("patches")
        if not isinstance(patches, list) or not patches:
            raise SystemExit("%s pack.json 的 patches 必须为非空数组" % d.name)
        if len(samples.get("positive") or []) < 1 or len(samples.get("negative") or []) < 3:
            raise SystemExit("%s 样本不足（正样本>=1、反样本>=3）" % d.name)
        found.append((d.name, d, pack))
    if not found:
        raise SystemExit("未找到任何社区规则包目录（community-rulepacks/<slug>/pack.json）")
    return found


def parse_priv_raw(b64_or_hex):
    s = (b64_or_hex or "").strip()
    if not s:
        return None
    raw = None
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception:
        try:
            raw = bytes.fromhex(s)
        except Exception as e:
            raise ValueError("Ed25519 私钥必须为 base64 或 hex 编码：%s" % e)
    if len(raw) == 64:
        return raw
    raise ValueError("Ed25519 私钥长度应为 64 字节（Go ed25519.PrivateKey），当前 %d 字节" % len(raw))


def sign_and_publish(args, found):
    kwafd = str(Path(args.kwafd).resolve())
    if not Path(kwafd).is_file():
        raise SystemExit("找不到 kwafd 二进制：" + kwafd)

    priv_text = ""
    if args.priv_env:
        priv_text = os.environ.get(args.priv_env, "")
    elif args.priv_file:
        priv_text = Path(args.priv_file).read_text(encoding="utf-8")
    if not priv_text.strip():
        raise SystemExit("未提供私钥（--priv-env 或 --priv-file）")

    raw_priv = parse_priv_raw(priv_text)
    pub_b64 = base64.b64encode(raw_priv[32:]).decode("ascii")

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "vendor_public.key").write_text(pub_b64 + "\n", encoding="utf-8")

    index_entries = []
    for slug, d, pack in found:
        ver = str(pack.get("version") or pack.get("pack_version") or "1.0.0")
        out_file = out_dir / ("%s.kwafpack" % slug)
        with tempfile.NamedTemporaryFile("w", suffix=".key", delete=False, encoding="utf-8") as kf:
            kf.write(priv_text.strip() + "\n")
            ktmp = Path(kf.name)
        try:
            os.chmod(str(ktmp), 0o600)
            r = run([kwafd, "pack-rules", "--in", str(d / "pack.json"), "--out", str(out_file),
                     "--name", pack["name"], "--priv", str(ktmp), "--gzip", "1"])
            if out_file.read_bytes()[:5] != b"KWPK2":
                raise RuntimeError("%s 输出不是 KWPK2 格式" % out_file.name)
            u = run([kwafd, "unpack-rules", "--in", str(out_file), "--pub", str(out_dir / "vendor_public.key")])
            uj = json.loads(u.stdout)
            if not uj.get("verified"):
                raise RuntimeError("%s 公钥验签未通过" % out_file.name)
            got_n = len(uj["payload"]["patches"])
            if got_n != len(pack["patches"]):
                raise RuntimeError("%s 验签解包规则数 %d 与源 %d 不一致" % (out_file.name, got_n, len(pack["patches"])))
        finally:
            ktmp.unlink(missing_ok=True)

        data = out_file.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        (out_dir / (out_file.name + ".sha256")).write_text("%s  %s\n" % (sha, out_file.name), encoding="utf-8")
        index_entries.append({
            "pack_id": pack.get("pack_id") or slug,
            "slug": slug,
            "name": pack["name"],
            "version": ver,
            "description": pack.get("description", ""),
            "rules": len(pack["patches"]),
            "file": out_file.name,
            "sha256": sha,
            "size_bytes": len(data),
        })
        print("[pack] 已签名并通过公钥验签：%s（%d 条规则，sha256=%s）" % (out_file.name, len(pack["patches"]), sha[:16]))

    index = {
        "format": "KWPK2",
        "signature": "Ed25519 (public payload, anti-tamper)",
        "vendor_pubkey": pub_b64,
        "packs": index_entries,
    }
    (out_dir / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("[pack] 已生成 index.json 与 vendor_public.key，共 %d 个规则包" % len(index_entries))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--skip-go-test", action="store_true")
    ap.add_argument("--kwafd", default="", help="kwafd 二进制路径（用于签名或自测）")
    ap.add_argument("--priv-file", default="")
    ap.add_argument("--priv-env", default="")
    ap.add_argument("--out", default="dist-rulepacks")
    args = ap.parse_args()

    found = verify_structure()
    print("[verify] 目录与 JSON 结构检查通过，共 %d 个包" % len(found))

    go_bin = shutil.which("go") or "/usr/local/go/bin/go"
    if not args.skip_go_test:
        run([go_bin, "test", "-run", "TestCommunityRulepacksSpec", "-v", "."], cwd=ROOT / "kwafd")
        print("[verify] Coraza 编译、正样本全命中与反样本零误报测试通过")

    if not args.verify_only:
        sign_and_publish(args, found)


if __name__ == "__main__":
    main()
