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


if __name__ == "__main__":
    unittest.main()
