#!/usr/bin/env python3
"""KWAF 面板在线检查更新与一键升级单元测试（全部 mock 网络与重定向本地临时目录，不触碰生产路径）。"""
import functools
import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load_mod("kwaf_main_self_update_test", ROOT / "plugin" / "kwaf" / "kwaf_main.py")


class PanelSelfUpdateBackendTests(unittest.TestCase):
    def setUp(self):
        self.inst = M.kwaf_main()
        self.tmp = tempfile.TemporaryDirectory(prefix="kwaf_upd_unit_")
        t = Path(self.tmp.name)
        self.plugin_dir = t / "plugin"
        (self.plugin_dir / "scripts").mkdir(parents=True)
        (self.plugin_dir / "info.json").write_text(json.dumps({"versions": "27.1.2"}), encoding="utf-8")
        shutil.copy2(ROOT / "plugin" / "kwaf" / "scripts" / "self_update_runner.py", self.plugin_dir / "scripts" / "self_update_runner.py")

        patches = [
            mock.patch.object(M, "PLUGIN_DIR", str(self.plugin_dir)),
            mock.patch.object(M, "_SELF_UPDATE_STATUS_PATH", str(t / "data" / "self_update_status.json")),
            mock.patch.object(M, "_SELF_UPDATE_LOG_PATH", str(t / "data" / "self_update.log")),
            mock.patch.object(M, "_read_crs_status", return_value={}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        M._SELF_UPDATE_CACHE["ts"] = 0.0
        M._SELF_UPDATE_CACHE["data"] = None
        self.addCleanup(self.tmp.cleanup)

    def _primary_payload(self, latest="27.1.2", tag="v27.1.2"):
        return {
            "ok": True, "status": True, "latest_version": latest, "tag_name": tag,
            "notes": "release notes body", "html_url": "https://github.com/cocode-kumastudio/KWAF/releases/tag/" + tag,
            "published_at": "2027-01-01T08:00:00Z", "stale": False,
            "packages": {"install_script": "https://github.com/cocode-kumastudio/KWAF/releases/download/%s/install.sh" % tag},
            "assets": [{"name": "install.sh", "sha256": "a" * 64}],
        }

    def test_check_plugin_update_primary_source(self):
        with mock.patch.object(M, "_http_get_json", return_value=self._primary_payload("27.1.3", "v27.1.3")) as mget:
            r = self.inst.check_plugin_update({"force": "1"})
            self.assertTrue(r["status"])
            self.assertTrue(r["update_available"])
            self.assertEqual(r["tag_name"], "v27.1.3")
            self.assertEqual(r["source"], "waf.kuma2.cn")
            self.assertEqual(r["install_sha256"], "a" * 64)
            mget.assert_called_once()
        # cache hit without force within TTL should not call network again
        with mock.patch.object(M, "_http_get_json", side_effect=AssertionError("should use cache")):
            r2 = self.inst.check_plugin_update({})
            self.assertTrue(r2["status"])
            self.assertEqual(r2["latest_version"], "27.1.3")

    def test_check_plugin_update_fallback_and_stale_cache(self):
        gh = {
            "tag_name": "v27.1.4", "body": "gh notes",
            "html_url": "https://github.com/cocode-kumastudio/KWAF/releases/tag/v27.1.4",
            "published_at": "2027-01-01T08:00:00Z",
            "assets": [{"name": "install.sh", "browser_download_url": "https://github.com/cocode-kumastudio/KWAF/releases/download/v27.1.4/install.sh"}],
        }

        def side(url, timeout=8):
            if "waf.kuma2.cn" in url:
                raise RuntimeError("boom primary")
            return gh

        with mock.patch.object(M, "_http_get_json", side_effect=side):
            r = self.inst.check_plugin_update({"force": True})
        self.assertTrue(r["status"])
        self.assertEqual(r["source"], "github")
        self.assertTrue(r["update_available"])
        self.assertEqual(r["tag_name"], "v27.1.4")


    def test_check_plugin_update_all_failed_and_stale(self):
        # first success -> then all sources down -> stale fallback
        with mock.patch.object(M, "_http_get_json", return_value=self._primary_payload("27.1.3", "v27.1.3")):
            first = self.inst.check_plugin_update({"force": True})
        self.assertTrue(first["status"])
        with mock.patch.object(M, "_http_get_json", side_effect=RuntimeError("offline")):
            r = self.inst.check_plugin_update({"force": True})
            self.assertTrue(r["status"])
            self.assertTrue(r["stale_cache"])
        M._SELF_UPDATE_CACHE["data"] = None
        with mock.patch.object(M, "_http_get_json", side_effect=RuntimeError("offline")):
            r2 = self.inst.check_plugin_update({"force": True})
        self.assertFalse(r2["status"])

    def test_start_self_update_input_guards(self):
        for bad_tag in ("; id", "v27.1", "../etc"):
            r_bad = self.inst.start_plugin_self_update({"tag": bad_tag})
            self.assertFalse(r_bad["status"], bad_tag)

        r_down = self.inst.start_plugin_self_update({"tag": "v27.1.0"})
        self.assertFalse(r_down["status"])
        self.assertIn("降级", r_down["msg"])

        r_proxy = self.inst.start_plugin_self_update({"tag": "v27.1.2", "gh_proxy": "http://evil"})
        self.assertFalse(r_proxy["status"])

        with mock.patch.object(M, "_self_update_status_snapshot", return_value={"running": True, "pid": 12345}):
            r_busy = self.inst.start_plugin_self_update({"tag": "v27.1.3"})
            self.assertFalse(r_busy["status"])

        with mock.patch.object(M, "_read_crs_status", return_value={"running": True, "pid": os.getpid()}):
            r_crs = self.inst.start_plugin_self_update({"tag": "v27.1.3"})
            self.assertFalse(r_crs["status"])

    def test_self_update_status_stale_pid_recovery(self):
        # running status with dead pid and matching installed version -> recovered ok
        st_path = Path(M._SELF_UPDATE_STATUS_PATH)
        st_path.parent.mkdir(parents=True, exist_ok=True)
        st_path.write_text(json.dumps({
            "running": True, "pid": 999999, "target": "v27.1.2", "started_at": time.time() - 60,
        }), encoding="utf-8")
        with mock.patch.object(M, "_pid_alive", return_value=False):
            snap = self.inst.get_plugin_self_update_status({})["update"]
        self.assertFalse(snap["running"])
        self.assertTrue(snap["ok"])
        self.assertTrue(snap["recovered"])


class InstallScriptWatchdogGuardTests(unittest.TestCase):
    def test_root_install_sh_sets_manual_restart_mark(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        touch_pos = text.index("touch /run/kwaf_manual_restart")
        restart_pos = text.index("systemctl restart kwafd.service")
        self.assertLess(touch_pos, restart_pos)
        self.assertIn("rm -f /run/kwaf_manual_restart", text)


class SelfUpdateRunnerOfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("bash"):
            raise unittest.SkipTest("bash not available on this machine")

    def _serve_dir(self, root_dir):
        class _QuietHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(root_dir), **kwargs)
            def log_message(self, *args):
                pass
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        return httpd

    def test_runner_success_and_sha_mismatch_rejections(self):
        with tempfile.TemporaryDirectory(prefix="kwaf_runner_it_") as td:
            root = Path(td)
            srv_dir = root / "srv"
            srv_dir.mkdir()
            work = root / "work"
            work.mkdir()
            info_path = work / "info.json"
            info_path.write_text(json.dumps({"versions": "27.1.2"}), encoding="utf-8")
            marker = work / "executed.marker"

            script_body = (
                "#!/usr/bin/env bash\n"
                "set -e\n"
                "printf '{\"versions\": \"%s\"}\\n' '27.1.3' > \"$FAKE_INFO_PATH\"\n"
                "touch \"$FAKE_MARKER\"\n"
                "echo 'fake install done'\n"
            ).encode("utf-8")
            script_file = srv_dir / "install.sh"
            script_file.write_bytes(script_body)
            digest = hashlib.sha256(script_body).hexdigest()
            (srv_dir / "install.sh.sha256").write_text("%s  install.sh\n" % digest, encoding="utf-8")

            httpd = self._serve_dir(srv_dir)
            self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close()))
            url = "http://127.0.0.1:%d/install.sh" % httpd.server_address[1]
            runner = str(ROOT / "plugin" / "kwaf" / "scripts" / "self_update_runner.py")

            def run_case(tag, sha_arg, serve_hash, out_name):
                (srv_dir / "install.sh.sha256").write_text(serve_hash, encoding="utf-8")
                info_path.write_text(json.dumps({"versions": "27.1.2"}), encoding="utf-8")
                if marker.exists():
                    marker.unlink()
                st_file = work / ("st_" + out_name + ".json")
                log_file = work / ("log_" + out_name + ".log")
                env = dict(os.environ)
                env.update({
                    "KWAF_SELF_STATUS_PATH": str(st_file),
                    "KWAF_SELF_LOG_PATH": str(log_file),
                    "KWAF_SELF_LOCK_PATH": str(work / ("lock_" + out_name)),
                    "KWAF_SELF_PLUGIN_INFO": str(info_path),
                    "KWAF_SELF_SOCKET": str(work / "nonexistent.sock"),
                    "KWAF_SELF_INSTALL_URL": url,
                    "KWAF_SELF_ALLOW_HTTP_TEST": "1",
                    "KWAF_SELF_SKIP_HEALTH": "1",
                    "FAKE_INFO_PATH": str(info_path),
                    "FAKE_MARKER": str(marker),
                })
                p = subprocess.run([sys.executable, runner, tag] + ([sha_arg] if sha_arg else []), env=env, capture_output=True, text=True, timeout=60)
                st = json.loads(st_file.read_text(encoding="utf-8"))
                return p, st, marker.exists(), json.loads(info_path.read_text(encoding="utf-8"))["versions"]

            # 1) valid sha + matching API sha -> executes, info.json updated
            p1, st1, executed1, ver1 = run_case("v27.1.3", digest, "%s  install.sh\n" % digest, "ok")
            self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr + str(st1))
            self.assertTrue(st1["ok"] and not st1["running"])
            self.assertTrue(executed1)
            self.assertEqual(ver1, "27.1.3")

            # 2) tampered .sha256 file -> rejected before execution
            p2, st2, executed2, _ = run_case("v27.1.3", "", "%s  install.sh\n" % ("0" * 64), "badsha")
            self.assertNotEqual(p2.returncode, 0)
            self.assertFalse(st2["ok"] or executed2)
            self.assertIn("sha256", st2["message"].lower() + st2.get("log_tail", "").lower())

            # 3) valid .sha256 but API-provided expected sha mismatch -> rejected
            p3, st3, executed3, _ = run_case("v27.1.3", "b" * 64, "%s  install.sh\n" % digest, "apissha")
            self.assertNotEqual(p3.returncode, 0)
            self.assertFalse(st3["ok"] or executed3)


if __name__ == "__main__":
    unittest.main()
