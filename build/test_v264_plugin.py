#!/usr/bin/env python3
"""KWAF v26.4.0 插件后端单元测试：精准加白、影子、超时/Body 策略、Mirror Nginx 注入与回滚、多机主控。
全部外部命令与 UDS 调用均 mock，不触碰真实宝塔目录与 Nginx。
"""
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load_mod("kwaf_main_v264_test", ROOT / "plugin" / "kwaf" / "kwaf_main.py")


class SettingsV264Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inst = M.kwaf_main()

    def _save(self, payload):
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as cd:
            r = self.inst.update_settings({"payload": json.dumps(payload)})
            return r, cd

    def test_new_settings_accepted_and_normalized(self):
        r, cd = self._save({
            "body_limit_action": "reject",
            "upstream_header_timeout_sec": "180",
            "shadow_enabled": "on",
            "shadow_rule_ids": "941100, 920170 941100",
            "shadow_auto_promote_hours": "12",
            "mirror_enabled": "1",
            "mirror_listen": "127.0.0.1:18081",
            "metrics_listen": "127.0.0.1:19190",
        })
        self.assertTrue(r["status"], r)
        body = cd.call_args[0][2]
        self.assertEqual(body["body_limit_action"], "reject")
        self.assertEqual(body["upstream_header_timeout_sec"], 180)
        self.assertIs(body["shadow_enabled"], True)
        self.assertEqual(body["shadow_rule_ids"], [941100, 920170])
        self.assertEqual(body["shadow_auto_promote_hours"], 12)
        self.assertIs(body["mirror_enabled"], True)
        self.assertEqual(body["mirror_listen"], "127.0.0.1:18081")

    def test_new_settings_invalid_values_rejected(self):
        bad_cases = [
            {"body_limit_action": "drop_connection"},
            {"upstream_header_timeout_sec": 5},
            {"shadow_auto_promote_hours": -1},
            {"shadow_rule_ids": "1000000"},
            {"mirror_listen": "0.0.0.0:18081"},
            {"mirror_listen": "not-an-addr"},
            {"metrics_listen": "127.0.0.1:99999"},
        ]
        for payload in bad_cases:
            r, cd = self._save(payload)
            self.assertFalse(r["status"], "should reject: %r" % (payload,))
            cd.assert_not_called()


class ExceptionAndTuningAPITests(unittest.TestCase):
    def setUp(self):
        self.inst = M.kwaf_main()

    def test_add_exception_scope_validation(self):
        bad = [
            {"scope": "bad_scope", "rule_id": 941100},
            {"scope": "uri_param", "rule_id": 941100, "host": "a.com", "uri": "/x", "param": "bad name"},
            {"scope": "uri_rule", "rule_id": 941100, "host": "a.com", "uri": "no-slash"},
            {"scope": "site_rule", "rule_id": 941100, "host": 'a.com"bad'},
            {"scope": "uri_rule", "rule_id": 941100, "host": "a.com", "uri": '/a"b'},
        ]
        for p in bad:
            with mock.patch.object(M, "_call_daemon") as cd:
                r = self.inst.add_exception(p)
                self.assertFalse(r["status"], "should reject %r" % p)
                cd.assert_not_called()

    def test_add_exception_success_payload(self):
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True, "msg": "ok"}) as cd:
            r = self.inst.add_exception({
                "event_id": "12", "scope": "uri_param", "rule_id": "941100",
                "host": "API.Example.com", "uri": "/search", "param": "keyword",
                "note": "搜索关键词误报",
            })
            self.assertTrue(r["status"])
            args = cd.call_args[0]
            self.assertEqual(args[:2], ("/api/exceptions/add", "POST"))
            self.assertEqual(args[2]["host"], "api.example.com")
            self.assertEqual(args[2]["scope"], "uri_param")
            self.assertEqual(args[2]["param"], "keyword")
            self.assertIs(args[2]["save_fp_sample"], True)

    def test_toggle_delete_and_shadow_calls(self):
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as cd:
            self.assertFalse(self.inst.toggle_exception({"id": 0})["status"])
            self.assertTrue(self.inst.toggle_exception({"id": 3, "enabled": "false"})["status"])
            self.assertEqual(cd.call_args[0][2], {"id": 3, "enabled": False})
            self.assertFalse(self.inst.delete_exception({})["status"])
            self.assertTrue(self.inst.delete_exception({"rule_id": 930100})["status"])
            self.assertFalse(self.inst.promote_shadow_rule({"rule_id": 0})["status"])
            self.assertTrue(self.inst.promote_shadow_rule({"rule_id": 941100})["status"])

    def test_site_tuning_validation_and_forward(self):
        for bad in ({"name": "../x"}, {"name": "a.com", "upstream_timeout_sec": 5},
                    {"name": "a.com", "tech_stack": "ruby"}):
            with mock.patch.object(M, "_call_daemon") as cd:
                r = self.inst.save_site_tuning(bad)
                self.assertFalse(r["status"])
                cd.assert_not_called()
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as cd:
            r = self.inst.save_site_tuning({
                "name": "a.com", "upstream_timeout_sec": "300",
                "tech_stack": "Java", "tech_stack_prune": "true",
            })
            self.assertTrue(r["status"])
            self.assertEqual(cd.call_args[0][2], {
                "name": "a.com", "upstream_timeout_sec": 300,
                "tech_stack": "java", "tech_stack_prune": True,
            })

    def test_push_master_policy(self):
        with mock.patch.object(M, "_call_daemon") as cd:
            self.assertFalse(self.inst.push_master_policy({"payload": json.dumps({})})["status"])
            cd.assert_not_called()
        with mock.patch.object(M, "_call_daemon", return_value={"ok": True}) as cd:
            r = self.inst.push_master_policy({"payload": json.dumps({
                "push_exceptions": True, "push_whitelist": "1",
                "peer_urls": ["http://10.0.0.2:9443", "javascript:x"], "ban_sec": 900,
            })})
            self.assertTrue(r["status"])
            body = cd.call_args[0][2]
            self.assertTrue(body["push_exceptions"])
            self.assertTrue(body["push_whitelist"])
            self.assertFalse(body["push_blacklist"])
            self.assertEqual(body["peer_urls"], ["http://10.0.0.2:9443"])
            self.assertEqual(body["ban_sec"], 900)


VHOST_1 = """# auto generated by bt
server {
    listen 80;
    server_name a.example.com;
    # braces in comment } } {
    root /www/wwwroot/a; # inline {
    if ($uri ~ "x{y}") {
        rewrite ^ /index.php last;
    }
    location / {
        proxy_pass http://127.0.0.1:9000;
    }
}
"""


class MirrorNginxTests(unittest.TestCase):
    def setUp(self):
        self.inst = M.kwaf_main()
        self.tmp = tempfile.TemporaryDirectory()
        self.vdir = self.tmp.name
        self.vfile = os.path.join(self.vdir, "a.example.com.conf")
        with open(self.vfile, "w", encoding="utf-8") as f:
            f.write(VHOST_1)
        self.nginx_ok = True
        self.daemon_cfg = {"mirror_enabled": False, "mirror_listen": "127.0.0.1:18081"}
        self.daemon_posts = []
        self.reload_calls = 0

        def fake_daemon(path, method="GET", payload=None, timeout=30):
            if path == "/api/config" and method == "GET":
                return dict(self.daemon_cfg)
            if path == "/api/config" and method == "POST":
                self.daemon_posts.append(dict(payload))
                self.daemon_cfg.update(payload)
                return {"ok": True}
            return {"ok": True}

        def fake_run(cmd, **kw):
            if cmd[1:2] == ["-t"]:
                rc = 0 if self.nginx_ok else 1
                return subprocess.CompletedProcess(cmd, rc, "", "nginx: [emerg] duplicate location\n" if rc else "nginx: configuration file syntax is ok")
            if cmd[1:3] == ["-s", "reload"]:
                self.reload_calls += 1
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        patches = [
            mock.patch.object(M, "VHOST_DIR", self.vdir),
            mock.patch.object(M, "_nginx_binary", return_value="/fake/nginx"),
            mock.patch.object(M, "_call_daemon", side_effect=fake_daemon),
            mock.patch.object(M.subprocess, "run", side_effect=fake_run),
            mock.patch.object(M.shutil, "copy2", side_effect=lambda s, d: shutil.copyfile(s, d)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)

    def read_vhost(self):
        with open(self.vfile, encoding="utf-8") as f:
            return f.read()

    def test_server_positions_ignore_strings_and_comments(self):
        pos = M._server_block_closing_positions(VHOST_1)
        self.assertEqual(len(pos), 1)
        self.assertEqual(VHOST_1[pos[0]], "}")

    def test_mirror_enable_idempotent_and_disable_clean(self):
        r = self.inst.set_mirror_nginx({"site": "a.example.com", "enable": "1"})
        self.assertTrue(r["status"], r)
        txt = self.read_vhost()
        self.assertEqual(txt.count("# BEGIN KWAF_MIRROR"), 1)
        self.assertEqual(txt.count("mirror @kwaf_mirror_eval;"), 1)
        self.assertIn("location @kwaf_mirror_eval", txt)
        self.assertIn("proxy_pass http://127.0.0.1:18081;", txt)
        self.assertIn("mirror_enabled", self.daemon_posts[0])
        self.assertTrue(self.daemon_posts[0]["mirror_enabled"])
        self.assertTrue(os.path.isfile(self.vfile + ".kwaf_mirror.bak"))
        self.assertGreaterEqual(self.reload_calls, 1)

        # 再次开启幂等：不出现重复块
        r2 = self.inst.set_mirror_nginx({"site": "a.example.com", "enable": "1"})
        self.assertTrue(r2["status"], r2)
        self.assertEqual(self.read_vhost().count("# BEGIN KWAF_MIRROR"), 1)

        # 关闭后清理标记并关闭核心监听器
        r3 = self.inst.set_mirror_nginx({"site": "a.example.com", "enable": "0"})
        self.assertTrue(r3["status"], r3)
        self.assertNotIn("# BEGIN KWAF_MIRROR", self.read_vhost())
        self.assertFalse(self.daemon_cfg["mirror_enabled"])

    def test_nginx_test_failure_auto_rollback(self):
        self.nginx_ok = False
        r = self.inst.set_mirror_nginx({"site": "a.example.com", "enable": "1"})
        self.assertFalse(r["status"])
        self.assertIn("已自动回滚", r["msg"])
        self.assertEqual(self.read_vhost(), VHOST_1)
        self.assertFalse(self.daemon_cfg["mirror_enabled"], "失败后核心 mirror 开关应恢复关闭")

    def test_site_name_traversal_rejected(self):
        r = self.inst.set_mirror_nginx({"site": "../nginx.conf", "enable": "1"})
        self.assertFalse(r["status"])


if __name__ == "__main__":
    unittest.main()
