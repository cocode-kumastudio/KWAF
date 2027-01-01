#!/usr/bin/env python3
"""CRIPC 插件后端接口单测：mock _call_daemon，验证参数清洗、透传路径与错误包装（不触碰真实 UDS）。"""
import importlib.util
import json
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load_mod("kwaf_main_crip_test", ROOT / "plugin" / "kwaf" / "kwaf_main.py")


class CRIPCPluginTests(unittest.TestCase):
    def setUp(self):
        self.inst = M.kwaf_main()

    def test_get_status_and_sync_forwarding(self):
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "enabled": False, "seq": 0}) as mcall:
            r = self.inst.get_crip_status({})
            self.assertTrue(r["status"])
            mcall.assert_called_once_with("/api/cripc/status", "GET", timeout=20)
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "seq": 12}) as mcall:
            r = self.inst.sync_crip({})
            self.assertTrue(r["status"])
            mcall.assert_called_once_with("/api/cripc/sync", "POST", {}, timeout=160)

    def test_save_crip_config_validation_and_cleaning(self):
        bad_profile = self.inst.save_crip_config({"payload": json.dumps({"profile": "extreme"})})
        self.assertFalse(bad_profile["status"])
        bad_url = self.inst.save_crip_config({"payload": json.dumps({"feed_url": "javascript:1"})})
        self.assertFalse(bad_url["status"])
        bad_json = self.inst.save_crip_config({"payload": "{broken"})
        self.assertFalse(bad_json["status"])

        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "msg": "CRIPC 配置已热生效"}) as mcall:
            r = self.inst.save_crip_config({"payload": json.dumps({
                "enabled": "1", "profile": "balanced", "categories": ["webattack", "webattack", "evil"],
                "sync_interval_sec": 10, "feed_url": "https://cripc.kuma2.cn",
            })})
            self.assertTrue(r["status"], r)
            args = mcall.call_args[0]
            self.assertEqual(args[0], "/api/cripc/config")
            self.assertEqual(args[1], "POST")
            sent = args[2]
            self.assertEqual(sent["enabled"], True)
            self.assertEqual(sent["categories"], ["webattack"])
            self.assertEqual(sent["sync_interval_sec"], 60)
            self.assertEqual(sent["feed_url"], "https://cripc.kuma2.cn")

    def test_lookup_and_whitelist(self):
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "found": True, "entries": []}) as mcall:
            r = self.inst.lookup_crip({"ip": "1.2.3.4"})
            self.assertTrue(r["status"])
            mcall.assert_called_once_with("/api/cripc/lookup?ip=1.2.3.4", "GET", timeout=15)
        self.assertFalse(self.inst.lookup_crip({"ip": "  "})["status"])

        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "msg": "已加白"}) as mcall:
            r = self.inst.whitelist_crip_ip({"ip": "5.6.7.8"})
            self.assertTrue(r["status"])
            mcall.assert_called_once_with("/api/cripc/whitelist", "POST", {"ip": "5.6.7.8"}, timeout=30)
        self.assertFalse(self.inst.whitelist_crip_ip({"ip": ""})["status"])

    def test_daemon_error_wrapping(self):
        with mock.patch.object(M, "_call_daemon", return_value={"ok": False, "error": "CRIPC 尚未启用"}):
            r = self.inst.sync_crip({})
            self.assertFalse(r["status"])
            self.assertEqual(r["msg"], "CRIPC 尚未启用")

    def test_report_status_config_and_revoke(self):
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "enabled": False, "pending_count": 0}) as mcall:
            r = self.inst.get_crip_report_status({})
            self.assertTrue(r["status"])
            self.assertFalse(r["enabled"])
            mcall.assert_called_once_with("/api/cripc/report/status", "GET", timeout=20)
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as mcall:
            self.inst.get_crip_report_status({"remote": "1"})
            mcall.assert_called_once_with("/api/cripc/report/status?remote=1", "GET", timeout=20)

        # 参数校验：坏 JSON、非 http(s) 地址、越界间隔、空补丁
        self.assertFalse(self.inst.save_crip_report_config({"payload": "{bad"})["status"])
        self.assertFalse(self.inst.save_crip_report_config({"payload": "{}"})["status"])
        self.assertFalse(self.inst.save_crip_report_config({"payload": json.dumps({"report_url": "javascript:1"})})["status"])
        self.assertFalse(self.inst.save_crip_report_config({"payload": json.dumps({"report_interval_sec": 10})})["status"])
        self.assertFalse(self.inst.save_crip_report_config({"payload": json.dumps({"report_interval_sec": 99999})})["status"])

        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "enabled": True, "msg": "已加入社区共享计划（Opt-in）"}) as mcall:
            r = self.inst.save_crip_report_config({"payload": json.dumps({
                "report_enabled": "1", "report_url": "https://cripc.kuma2.cn/", "report_interval_sec": 30,
            })})
            # interval=30 越界应拒绝
            self.assertFalse(r["status"])
            self.assertFalse(mcall.called)

        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "enabled": True}) as mcall:
            r = self.inst.save_crip_report_config({"payload": json.dumps({
                "report_enabled": "true", "report_url": "https://cripc.kuma2.cn/", "report_interval_sec": 300,
            })})
            self.assertTrue(r["status"], r)
            mcall.assert_called_once_with("/api/cripc/report/config", "POST", {
                "report_enabled": True, "report_url": "https://cripc.kuma2.cn", "report_interval_sec": 300,
            }, timeout=60)

        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "server_ok": True, "revoked": 2, "msg": "已撤销"}) as mcall:
            r = self.inst.revoke_crip_report({"disable": "1"})
            self.assertTrue(r["status"])
            self.assertEqual(r["msg"], "已撤销")
            mcall.assert_called_once_with("/api/cripc/report/revoke", "POST", {"disable": True}, timeout=30)

        with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as mcall:
            self.inst.revoke_crip_report({})
            mcall.assert_called_once_with("/api/cripc/report/revoke", "POST", {"disable": True}, timeout=30)


if __name__ == "__main__":
    unittest.main()
