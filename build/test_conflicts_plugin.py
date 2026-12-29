#!/usr/bin/env python3
"""kwaf_main.py 冲突接口与卸载恢复顺序单元测试（全部 mock 网络/子进程，不触碰真实系统）。"""
import importlib.util
import os
import tempfile
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
MOD_PATH = ROOT / "plugin" / "kwaf" / "kwaf_main.py"


def load_plugin():
    spec = importlib.util.spec_from_file_location("kwaf_main_test", str(MOD_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ConflictPluginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load_plugin()
        cls.inst = cls.m.kwaf_main()

    def test_bool_default_semantics(self):
        self.assertTrue(self.m._to_bool(self.m._get({}, "restore_conflicts", True)))
        self.assertFalse(self.m._to_bool(self.m._get({"restore_conflicts": "false"}, "restore_conflicts", True)))
        self.assertTrue(self.m._to_bool(self.m._get({"restore_conflicts": "true"}, "restore_conflicts", True)))

    def test_quarantine_requires_confirm_phrase(self):
        with mock.patch.object(self.m, "_call_daemon") as cd:
            r = self.inst.quarantine_btwaf({"confirm": "yes"})
            self.assertFalse(r["status"])
            cd.assert_not_called()

    def test_restore_requires_confirm_phrase(self):
        with mock.patch.object(self.m, "_call_daemon") as cd:
            r = self.inst.restore_btwaf({"confirm": "确认"})
            self.assertFalse(r["status"])
            cd.assert_not_called()

    def test_quarantine_forwards_confirm_and_total(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True, "msg": "done"}) as cd:
            r = self.inst.quarantine_btwaf({"confirm": "确认隔离", "include_total": "true"})
            self.assertTrue(r["status"])
            args, kwargs = cd.call_args
            self.assertEqual(args[0], "/api/conflicts/quarantine")
            self.assertEqual(args[1], "POST")
            self.assertEqual(args[2]["target"], "btwaf")
            self.assertTrue(args[2]["include_total"])

    def test_uninstall_wrong_confirm_does_nothing(self):
        with mock.patch.object(self.m, "_call_daemon") as cd, mock.patch.object(self.m.subprocess, "Popen") as pop:
            r = self.inst.uninstall_kwaf({"confirm": "卸载"})
            self.assertFalse(r["status"])
            cd.assert_not_called()
            pop.assert_not_called()

    def test_uninstall_order_disable_then_restore_then_cleanup(self):
        calls = []

        def fake_call(path, method="GET", payload=None, timeout=30):
            calls.append(path)
            if path == "/api/protection/disable_all":
                return {"ok": True, "proxy_stopped": True}
            if path == "/api/conflicts/restore":
                return {"ok": True, "msg": "官方 WAF 已恢复"}
            raise AssertionError("unexpected daemon path: " + path)

        with mock.patch.object(self.m, "_call_daemon", side_effect=fake_call), \
             mock.patch.object(self.m.subprocess, "Popen", return_value=object()) as pop, \
             mock.patch("builtins.open", create=True), \
             mock.patch.object(self.m.os, "chmod"):
            r = self.inst.uninstall_kwaf({"confirm": "确认卸载", "restore_conflicts": "true"})
            self.assertTrue(r["status"], r)
            self.assertEqual(calls[:2], ["/api/protection/disable_all", "/api/conflicts/restore"])
            self.assertEqual(pop.call_count, 1)
            self.assertIn("官方 WAF 已恢复", r["msg"])

    def test_uninstall_aborts_when_disable_all_fails(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": False, "proxy_stopped": False, "error": "busy"}) as cd, \
             mock.patch.object(self.m.subprocess, "Popen") as pop:
            r = self.inst.uninstall_kwaf({"confirm": "确认卸载", "restore_conflicts": "true"})
            self.assertFalse(r["status"])
            self.assertIn("卸载已中止", r["msg"])
            self.assertEqual(cd.call_count, 1)
            pop.assert_not_called()

    def test_uninstall_aborts_when_restore_fails_preserving_backups(self):
        def fake_call(path, method="GET", payload=None, timeout=30):
            if path == "/api/protection/disable_all":
                return {"ok": True, "proxy_stopped": True}
            if path == "/api/conflicts/restore":
                return {"ok": False, "error": "原路径已被重新生成，拒绝覆盖"}
            raise AssertionError(path)

        with mock.patch.object(self.m, "_call_daemon", side_effect=fake_call), \
             mock.patch.object(self.m.subprocess, "Popen") as pop:
            r = self.inst.uninstall_kwaf({"confirm": "确认卸载", "restore_conflicts": "true"})
            self.assertFalse(r["status"])
            self.assertIn("卸载已中止", r["msg"])
            self.assertIn("拒绝覆盖", r["msg"])
            pop.assert_not_called()

    def test_uninstall_skip_restore_preserves_backup_to_root(self):
        real_isfile = os.path.isfile

        def isfile_no_sock(p):
            if p.endswith("backups/conflicts/active.json"):
                return True
            return False

        copied = []

        def fake_copytree(src, dst):
            copied.append((src, dst))

        with mock.patch.object(self.m, "_call_daemon", side_effect=lambda path, *a, **k: {"ok": True, "proxy_stopped": True} if "disable_all" in path else {"ok": True}), \
             mock.patch.object(self.m.os.path, "isfile", side_effect=isfile_no_sock), \
             mock.patch.object(self.m.shutil, "copytree", side_effect=fake_copytree), \
             mock.patch("builtins.open", create=True), \
             mock.patch.object(self.m.os, "chmod"), \
             mock.patch.object(self.m.subprocess, "Popen", return_value=object()):
            r = self.inst.uninstall_kwaf({"confirm": "确认卸载", "restore_conflicts": "false"})
            self.assertTrue(r["status"], r)
            self.assertTrue(len(copied) == 1 and "/root/kwaf_conflict_backups_" in copied[0][1], copied)
            self.assertIn("/root/kwaf_conflict_backups_", r["msg"])

    def test_get_conflicts_deep_uses_post(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True, "items": []}) as cd:
            r = self.inst.get_conflicts({"deep": "true"})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][0], "/api/conflicts/scan")
            self.assertEqual(cd.call_args[0][1], "POST")


class OnboardingPluginTests(unittest.TestCase):
    def setUp(self):
        self.m = load_plugin()
        self.inst = self.m.kwaf_main()
        self.tmp = tempfile.TemporaryDirectory()
        self.m.AGREEMENT_FILE = os.path.join(self.tmp.name, "data", "agreement.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_agreement_initially_not_agreed(self):
        with mock.patch.object(self.m, "_call_daemon", side_effect=AssertionError("不应调用核心")):
            r = self.inst.get_agreement({})
        self.assertTrue(r["status"])
        self.assertFalse(r["agreed"])
        self.assertFalse(r["site_prompt_done"])

    def test_accept_agreement_persists_and_survives_reload(self):
        r = self.inst.accept_agreement({"agree": "1"})
        self.assertTrue(r["status"])
        self.assertFalse(r["site_prompt_done"])
        self.assertTrue(os.path.isfile(self.m.AGREEMENT_FILE))
        # 重新加载模块模拟新请求实例（指向同一 AGREEMENT_FILE）
        m2 = load_plugin()
        m2.AGREEMENT_FILE = self.m.AGREEMENT_FILE
        r2 = m2.kwaf_main().get_agreement({})
        self.assertTrue(r2["agreed"])
        self.assertEqual(r2["version"], self.m.AGREEMENT_VERSION)

    def test_agreement_version_mismatch_requires_reagree(self):
        self.m._write_agreement({"agreed": True, "version": "0.0-old", "site_prompt_done": True})
        r = self.inst.get_agreement({})
        self.assertFalse(r["agreed"])

    def test_dismiss_site_prompt_keeps_agreement(self):
        self.inst.accept_agreement({})
        r = self.inst.dismiss_site_prompt({})
        self.assertTrue(r["status"])
        g = self.inst.get_agreement({})
        self.assertTrue(g["agreed"])
        self.assertTrue(g["site_prompt_done"])

    def test_enable_all_sites_filters_invalid_and_forwards(self):
        fake_sites = [
            {"name": "a.com", "has_vhost": True},
            {"name": "b.com", "has_vhost": True},
            {"name": "no_vhost.com", "has_vhost": False},
            {"name": "../evil", "has_vhost": True},
        ]
        with mock.patch.object(self.m, "_list_bt_sites", return_value=fake_sites), \
             mock.patch.object(self.m, "_call_daemon", return_value={"ok": True, "msg": "已为 2 个站点开启拦截模式防护", "enabled_count": 2}) as cd:
            self.inst.accept_agreement({})
            r = self.inst.enable_all_sites({"mode": "observe"})
            self.assertTrue(r["status"])
            args, kwargs = cd.call_args[0][0], None
            self.assertEqual(cd.call_args[0][0], "/api/sites/enable_all")
            self.assertEqual(cd.call_args[0][1], "POST")
            self.assertEqual(cd.call_args[0][2]["mode"], "observe")
            self.assertEqual(cd.call_args[0][2]["names"], ["a.com", "b.com"])
            self.assertEqual(cd.call_args[1]["timeout"], 120)
            # 开启成功后自动标记提示已完成
            self.assertTrue(self.inst.get_agreement({})["site_prompt_done"])

    def test_enable_all_sites_no_vhost_does_not_call_daemon(self):
        with mock.patch.object(self.m, "_list_bt_sites", return_value=[{"name": "x", "has_vhost": False}]), \
             mock.patch.object(self.m, "_call_daemon") as cd:
            r = self.inst.enable_all_sites({"mode": "block"})
            self.assertFalse(r["status"])
            cd.assert_not_called()

    def test_enable_all_sites_does_not_mark_prompt_done_on_blocker_failure(self):
        with mock.patch.object(self.m, "_list_bt_sites", return_value=[{"name": "a.com", "has_vhost": True}]), \
             mock.patch.object(self.m, "_call_daemon", return_value={"ok": False, "error": "冲突检测发现阻断项"}):
            self.inst.accept_agreement({})
            r = self.inst.enable_all_sites({"mode": "block"})
            self.assertFalse(r["status"])
            self.assertFalse(self.inst.get_agreement({})["site_prompt_done"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
