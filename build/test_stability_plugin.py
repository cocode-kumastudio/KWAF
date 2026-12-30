#!/usr/bin/env python3
"""KWAF 26.0.0 稳定性功能单元测试（全部 mock 外部进程/网络/系统路径，不触碰真实宝塔与系统）。"""
import importlib.util
import json
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load_mod("kwaf_main_stability_test", ROOT / "plugin" / "kwaf" / "kwaf_main.py")
MENU = load_mod("kwaf_menu_stability_test", ROOT / "plugin" / "kwaf" / "kwaf_menu.py")


class PluginSettingsAndCrsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inst = M.kwaf_main()

    def test_update_settings_new_fields_normalization(self):
        payload = {
            "trusted_proxies": "10.0.0.0/8, 1.2.3.4 172.16.0.0/12",
            "upstream_tls_insecure": "true",
            "upstream_ca_file": "  /www/server/kwaf/ca.pem ",
            "crs_paranoia_level": "2",
            "crs_disabled_rules": "930130, 941100\n930130",
            "unknown_bad_key": "ignore-me",
        }
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as cd:
            r = self.inst.update_settings({"payload": json.dumps(payload)})
            self.assertTrue(r["status"])
            cd.assert_called_once()
            args = cd.call_args[0]
            self.assertEqual(args[0], "/api/config")
            self.assertEqual(args[1], "POST")
            body = args[2]
            self.assertEqual(body["trusted_proxies"], ["10.0.0.0/8", "1.2.3.4", "172.16.0.0/12"])
            self.assertIs(body["upstream_tls_insecure"], True)
            self.assertEqual(body["upstream_ca_file"], "/www/server/kwaf/ca.pem")
            self.assertEqual(body["crs_paranoia_level"], 2)
            self.assertEqual(body["crs_disabled_rules"], [930130, 941100])
            self.assertNotIn("unknown_bad_key", body)

    def test_update_settings_rejects_invalid_crs_fields(self):
        for bad in (
            {"crs_paranoia_level": 5},
            {"crs_paranoia_level": 0},
            {"crs_disabled_rules": "930130;touch /tmp/pwn"},
            {"crs_disabled_rules": "9999999"},
            {"crs_disabled_rules": 123},
        ):
            with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as cd:
                r = self.inst.update_settings({"payload": json.dumps(bad)})
                self.assertFalse(r["status"], bad)
                cd.assert_not_called()

    def test_update_crs_rules_rejects_bad_version(self):
        for bad in ("4.18.0; rm -rf /", "$(touch /tmp/x)", "4.18", "v4.18.0-rc1"):
            with mock.patch.object(M.subprocess, "Popen") as pop:
                r = self.inst.update_crs_rules({"version": bad})
                self.assertFalse(r["status"], bad)
                pop.assert_not_called()

    def test_update_crs_rules_launch_and_concurrency_guard(self):
        with tempfile.TemporaryDirectory() as td:
            sp = str(Path(td) / "crs_update_status.json")
            lp = str(Path(td) / "crs_update.log")
            fake_proc = types.SimpleNamespace(pid=4321)
            with mock.patch.object(M, "_CRS_STATUS_PATH", sp), \
                    mock.patch.object(M, "_CRS_LOG_PATH", lp), \
                    mock.patch.object(M.os.path, "isfile", return_value=True), \
                    mock.patch.object(M, "_read_crs_status", return_value={}), \
                    mock.patch.object(M.subprocess, "Popen", return_value=fake_proc) as pop:
                r = self.inst.update_crs_rules({"version": "4.19.0"})
                self.assertTrue(r["status"])
                args = pop.call_args[0][0]
                self.assertIsInstance(args, list)
                self.assertTrue(args[-2].replace("\\", "/").endswith("/scripts/crs_update.sh"), args)
                self.assertEqual(args[-1], "4.19.0")
                saved = json.loads(Path(sp).read_text(encoding="utf-8"))
                self.assertTrue(saved["running"])
                self.assertEqual(saved["pid"], 4321)

            with mock.patch.object(M, "_read_crs_status", return_value={"running": True, "pid": 4321, "started_at": time.time()}), \
                    mock.patch.object(M, "_pid_alive", return_value=True), \
                    mock.patch.object(M.subprocess, "Popen") as pop:
                r2 = self.inst.update_crs_rules({"version": "latest"})
                self.assertFalse(r2["status"])
                pop.assert_not_called()

    def test_get_crs_update_status_clears_stale_pid(self):
        with tempfile.TemporaryDirectory() as td:
            sp = str(Path(td) / "crs_update_status.json")
            Path(sp).write_text(json.dumps({"running": True, "pid": 99999, "target": "latest"}), encoding="utf-8")
            with mock.patch.object(M, "_CRS_STATUS_PATH", sp), \
                    mock.patch.object(M, "_pid_alive", return_value=False), \
                    mock.patch.object(M, "_call_daemon", return_value={"crs_version": "4.18.0", "crs_files": 26}):
                r = self.inst.get_crs_update_status({})
                self.assertTrue(r["status"])
                self.assertFalse(r["update"]["running"])
                self.assertTrue(r["update"].get("stale"))
                self.assertEqual(r["crs_version"], "4.18.0")


class MenuSelfHealTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        panel = root / "panel"
        kwaf_home = root / "kwaf"
        (panel / "config").mkdir(parents=True)
        (panel / "BTPanel/static/js").mkdir(parents=True)
        (panel / "BTPanel/templates/default").mkdir(parents=True)
        (panel / "plugin/kwaf").mkdir(parents=True)
        kwaf_home.mkdir(parents=True)

        self.p = {
            "PANEL": str(panel),
            "KWAF_HOME": str(kwaf_home),
            "BACKUP_DIR": str(kwaf_home / "menu_backup"),
            "MENU_JSON": str(panel / "config/menu.json"),
            "LOCAL_MENU_JSON": str(panel / "config/local_menu.json"),
            "ROUTER_JS": str(panel / "BTPanel/static/js/router.js"),
            "INDEX_JS": str(panel / "BTPanel/static/js/index.js"),
            "MAIN_JS": str(panel / "BTPanel/static/js/main.js"),
            "MAIN_LEGACY_JS": str(panel / "BTPanel/static/js/main-legacy.js"),
            "INDEX_HTML": str(panel / "BTPanel/templates/default/index.html"),
            "INIT_PY": str(panel / "BTPanel/__init__.py"),
            "MENU_FLAG": str(kwaf_home / "menu_enabled.flag"),
        }
        self.orig = {k: getattr(MENU, k) for k in self.p}
        for k, v in self.p.items():
            setattr(MENU, k, v)

        self.clean_router = "var routes=[...X];"
        self.clean_init = "@app.route('/waf', methods=method_all)\ndef waf(pdata=None):\n    return ''\n"
        self.clean_main = 'var r="./router.js?v=1";e.innerHTML = `<symbol id="icon-home"></symbol>`;'
        self._write_clean_state()

        patchers = [
            mock.patch.object(MENU, "restart_panel", return_value=None),
            mock.patch.object(MENU.subprocess, "run", return_value=types.SimpleNamespace(returncode=0, stdout="", stderr="")),
        ]
        for pm in patchers:
            pm.start()
            self.addCleanup(pm.stop)

    def _write_clean_state(self):
        Path(self.p["MENU_JSON"]).write_text(json.dumps({"menu": [{"id": "memuAsite", "title": "网站"}, {"id": "memuAfirewall", "title": "安全"}]}), encoding="utf-8")
        Path(self.p["ROUTER_JS"]).write_text(self.clean_router, encoding="utf-8")
        Path(self.p["INIT_PY"]).write_text(self.clean_init, encoding="utf-8")
        Path(self.p["MAIN_JS"]).write_text(self.clean_main, encoding="utf-8")
        Path(self.p["MAIN_LEGACY_JS"]).write_text(self.clean_main, encoding="utf-8")
        Path(self.p["INDEX_HTML"]).write_text('<script src="./static/js/index.js?v=1"></script>', encoding="utf-8")
        Path(self.p["INDEX_JS"]).write_text('import("./main.js?v=1")', encoding="utf-8")

    def _simulate_bt_upgrade_overwrite(self):
        self._write_clean_state()

    def tearDown(self):
        for k, v in self.orig.items():
            setattr(MENU, k, v)
        self.td.cleanup()

    def test_apply_ensure_heals_after_upgrade_and_is_idempotent(self):
        MENU.apply(restart=False)
        self.assertTrue(Path(self.p["MENU_FLAG"]).is_file())
        self.assertTrue(all(v for k, v in MENU.status().items() if k != "local_menu.json" or MENU.status().get(k) is None))
        self.assertTrue(MENU.status()["router"])

        self._simulate_bt_upgrade_overwrite()
        st_lost = MENU.status()
        self.assertFalse(st_lost["router"])
        self.assertFalse(st_lost["flask_route"])
        self.assertFalse(st_lost["menu.json"])

        healed = MENU.ensure(restart=False)
        self.assertTrue(healed["ok"])
        self.assertTrue(healed["healed"])
        self.assertTrue(healed.get("complete"))
        self.assertTrue(MENU.status()["router"])
        self.assertTrue(MENU.status()["flask_route"])
        self.assertTrue(MENU.status()["svg_symbol"])
        self.assertTrue(MENU.status()["menu.json"])

        second = MENU.ensure(restart=False)
        self.assertTrue(second["ok"])
        self.assertFalse(second["healed"])
        self.assertFalse(second.get("skipped"))

    def test_restore_disables_selfheal(self):
        MENU.apply(restart=False)
        MENU.restore(restart=False)
        self.assertFalse(Path(self.p["MENU_FLAG"]).exists())
        self._simulate_bt_upgrade_overwrite()
        res = MENU.ensure(restart=False)
        self.assertTrue(res["skipped"])
        self.assertFalse(res["healed"])
        self.assertFalse(MENU.status()["menu.json"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
