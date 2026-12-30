#!/usr/bin/env python3
"""kwaf_main.py 冲突接口与卸载恢复顺序单元测试（全部 mock 网络/子进程，不触碰真实系统）。"""
import importlib.util
import json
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



class AdvancedPluginTests(unittest.TestCase):
    def setUp(self):
        self.m = load_plugin()
        self.inst = self.m.kwaf_main()

    def _fake_cfg_daemon(self, existing_adv=None, calls=None):
        base_adv = {
            "license_key": "existing-license-key-123",
            "cluster_token": "existing-cluster-token",
            "upload_scan_enabled": False,
            "cluster_peers": [{"name": "n1", "url": "http://10.0.0.2:18888", "token": "peersecret", "enable": True}],
        }
        if existing_adv:
            base_adv.update(existing_adv)
        calls = calls if calls is not None else []

        def fake(path, method="GET", payload=None, timeout=30):
            calls.append((path, method, payload))
            if path == "/api/config" and method == "GET":
                return {"sites": {}, "advanced": dict(base_adv)}
            if path == "/api/config" and method == "POST":
                base_adv.update(payload.get("advanced", {}))
                return {"ok": True, "msg": "saved"}
            return {"ok": True, "msg": "ok"}

        return fake, calls

    def test_get_advanced_config_masks_secrets(self):
        fake, _ = self._fake_cfg_daemon()
        with mock.patch.object(self.m, "_call_daemon", side_effect=fake):
            r = self.inst.get_advanced_config({})
        self.assertTrue(r["status"], r)
        adv = r["advanced"]
        self.assertNotIn("license_key", adv)
        self.assertNotIn("cluster_token", adv)
        self.assertTrue(adv["license_key_set"])
        self.assertTrue(adv["cluster_token_set"])
        self.assertNotIn("token", adv["cluster_peers"][0])
        self.assertTrue(adv["cluster_peers"][0]["has_token"])

    def test_save_advanced_config_merges_and_preserves_blank_secret(self):
        fake, calls = self._fake_cfg_daemon()
        with mock.patch.object(self.m, "_call_daemon", side_effect=fake):
            r = self.inst.save_advanced_config({"payload": json.dumps({
                "upload_scan_enabled": "true",
                "license_key": "",
                "bot_guard_difficulty": "5",
            })})
        self.assertTrue(r["status"], r)
        posts = [c for c in calls if c[0] == "/api/config" and c[1] == "POST"]
        self.assertEqual(len(posts), 1)
        sent_adv = posts[0][2]["advanced"]
        self.assertTrue(sent_adv["upload_scan_enabled"])
        self.assertEqual(sent_adv["bot_guard_difficulty"], 5)
        self.assertEqual(sent_adv["license_key"], "existing-license-key-123")
        self.assertEqual(sent_adv["cluster_token"], "existing-cluster-token")
        self.assertFalse(any(c[0] == "/api/packs/reload" for c in calls))

    def test_save_advanced_config_license_change_triggers_pack_reload(self):
        fake, calls = self._fake_cfg_daemon()
        with mock.patch.object(self.m, "_call_daemon", side_effect=fake):
            r = self.inst.save_advanced_config({"payload": json.dumps({"license_key": "new-license-key-9876"})})
        self.assertTrue(r["status"], r)
        self.assertTrue(any(c[0] == "/api/packs/reload" and c[1] == "POST" for c in calls))

    def test_save_advanced_config_rejects_unknown_and_out_of_range(self):
        with mock.patch.object(self.m, "_call_daemon") as cd:
            r1 = self.inst.save_advanced_config({"payload": json.dumps({"proxy_enabled": False})})
            self.assertFalse(r1["status"])
            r2 = self.inst.save_advanced_config({"payload": json.dumps({"bot_guard_difficulty": 99})})
            self.assertFalse(r2["status"])
            cd.assert_not_called()

    def test_rollback_snapshot_validation_and_forward(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True}) as cd:
            self.assertFalse(self.inst.rollback_snapshot({"id": "../../etc"})["status"])
            cd.assert_not_called()
            r = self.inst.rollback_snapshot({"id": "20261229-120000-abc123"})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][:3], ("/api/rollout/rollback", "POST", {"id": "20261229-120000-abc123"}))

    def test_factory_patch_deploy_promote_and_generate_validation(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True}) as cd:
            self.assertFalse(self.inst.deploy_factory_patch({"rule": "SecRule A", "mode": "bad"})["status"])
            self.assertFalse(self.inst.generate_factory_patch({})["status"])
            cd.assert_not_called()
            r = self.inst.deploy_factory_patch({"rule": "SecRule ARGS", "mode": "shadow", "name": "p1"})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][0], "/api/patch_factory/deploy")
            self.assertEqual(cd.call_args[0][2]["mode"], "shadow")
            r2 = self.inst.promote_factory_patch({"id": "7", "block": "true"})
            self.assertTrue(r2["status"])
            self.assertEqual(cd.call_args[0][2], {"id": 7, "block": True})

    def test_rule_pack_import_sanitizes_name_and_delete_suffix(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True}) as cd:
            r = self.inst.import_rule_pack({"filename": "../../evil.kwafpack", "data_base64": "S1dQSzE="})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][2]["filename"], "evil.kwafpack")
            self.assertFalse(self.inst.delete_rule_pack({"filename": "evil.exe"})["status"])

    def test_cluster_broadcast_and_settings_validation(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True}) as cd:
            self.assertFalse(self.inst.broadcast_cluster({"type": "ban", "ip": "bad ip"})["status"])
            self.assertFalse(self.inst.save_cluster_settings({"listen": "bad listen", "enabled": "1"})["status"])
            cd.assert_not_called()
            r = self.inst.broadcast_cluster({"type": "ban", "ip": "203.0.113.9", "sec": "600"})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][0], "/api/cluster/broadcast")
            self.assertEqual(cd.call_args[0][2]["sec"], 600)


    def test_open_pack_and_json_import_wrappers(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True}) as cd:
            # .json 明文规则直接导入
            r = self.inst.import_rule_pack({"filename": "../../rules.json", "data_base64": "W10=", "force": "1"})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][0], "/api/packs/import")
            self.assertEqual(cd.call_args[0][2]["filename"], "rules.json")
            self.assertTrue(cd.call_args[0][2]["force"])

            # view_rule_pack 文件名安全校验
            cd.reset_mock()
            self.assertFalse(self.inst.view_rule_pack({"filename": "a.json"})["status"])
            self.assertFalse(self.inst.view_rule_pack({"filename": ""})["status"])
            cd.assert_not_called()
            r2 = self.inst.view_rule_pack({"filename": "../open.kwafpack"})
            self.assertTrue(r2["status"])
            self.assertEqual(cd.call_args[0][2], {"filename": "open.kwafpack"})

    def test_kwpack_v1_decrypt_and_recover_wrappers(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True}) as cd:
            # 解密恢复接口：支持 filename 或 data_base64，透传 license_key / import_to_patches / write_json
            r = self.inst.decrypt_rule_pack({"filename": "../legacy.kwafpack", "license_key": "SecretKey123", "import_to_patches": "1"})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][0], "/api/packs/decrypt_export")
            self.assertEqual(cd.call_args[0][1], "POST")
            body = cd.call_args[0][2]
            self.assertEqual(body["filename"], "legacy.kwafpack")
            self.assertEqual(body["license_key"], "SecretKey123")
            self.assertTrue(body["import_to_patches"])
            self.assertTrue(body["write_json"])

            # 缺文件参数必须拒绝且不发请求
            cd.reset_mock()
            self.assertFalse(self.inst.decrypt_rule_pack({"license_key": "SecretKey123"})["status"])
            self.assertFalse(self.inst.decrypt_rule_pack({"filename": "a.kwafpack", "license_key": "x" * 300})["status"])
            cd.assert_not_called()

            # import_rule_pack 透传 recover_plaintext 与 license_key
            r2 = self.inst.import_rule_pack({"filename": "v1.kwafpack", "data_base64": "S1dQSDE=", "license_key": "SecretKey123", "recover_plaintext": True})
            self.assertTrue(r2["status"])
            self.assertTrue(cd.call_args[0][2]["recover_plaintext"])
            self.assertEqual(cd.call_args[0][2]["license_key"], "SecretKey123")

            # view_rule_pack 透传临时 license_key
            self.inst.view_rule_pack({"filename": "v1.kwafpack", "license_key": "TempKey888"})
            self.assertEqual(cd.call_args[0][2], {"filename": "v1.kwafpack", "license_key": "TempKey888"})

    def test_bypass_precheck_and_spider_wrappers(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True}) as cd:
            r = self.inst.set_protection_bypass({"enable": "false"})
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][:3], ("/api/protection/bypass", "POST", {"enable": False}))

            r2 = self.inst.set_protection_bypass({"enable": True})
            self.assertTrue(r2["status"])
            self.assertEqual(cd.call_args[0][2], {"enable": True})

            self.assertTrue(self.inst.get_protection_bypass()["status"])
            self.assertEqual(cd.call_args[0][1], "GET")

            # 回放预检参数校验
            cd.reset_mock()
            self.assertFalse(self.inst.run_rules_precheck({"virtual_patches": "{bad json"})["status"])
            self.assertFalse(self.inst.run_rules_precheck({"virtual_patches": "{}"})["status"])
            cd.assert_not_called()
            self.assertTrue(self.inst.run_rules_precheck({"virtual_patches": '[{"id":1}]'})["status"])
            self.assertEqual(cd.call_args[0][2], {"virtual_patches": [{"id": 1}]})
            self.assertTrue(self.inst.get_rules_precheck_status()["status"])
            self.assertEqual(cd.call_args[0][0], "/api/rules/precheck/status")

            # 蜘蛛核验 IP 合法性校验
            cd.reset_mock()
            self.assertFalse(self.inst.verify_search_spider({"ip": "not-an-ip"})["status"])
            self.assertFalse(self.inst.verify_search_spider({"ip": ""})["status"])
            cd.assert_not_called()
            self.assertTrue(self.inst.verify_search_spider({"ip": "66.249.66.1"})["status"])
            self.assertEqual(cd.call_args[0][0], "/api/spider/verify?ip=66.249.66.1")

    def test_update_precheck_max_fp_range_validation(self):
        with mock.patch.object(self.m, "_call_daemon", return_value={"ok": True, "sites": [], "advanced": {}}) as cd:
            for bad in (0, -1, 50.1, 100, "abc"):
                cd.reset_mock()
                r = self.inst.save_advanced_config({"payload": json.dumps({"update_precheck_max_fp_pct": bad})})
                self.assertFalse(r["status"], "value should be rejected: %r" % bad)
                cd.assert_not_called()
            r = self.inst.save_advanced_config({"payload": json.dumps({
                "update_precheck_max_fp_pct": 2.5,
                "update_precheck_disabled": "false",
                "spider_whitelist_disabled": "true",
            })})
            self.assertTrue(r["status"])
            sent = cd.call_args[0][2]["advanced"]
            self.assertEqual(sent["update_precheck_max_fp_pct"], 2.5)
            self.assertFalse(sent["update_precheck_disabled"])
            self.assertTrue(sent["spider_whitelist_disabled"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
