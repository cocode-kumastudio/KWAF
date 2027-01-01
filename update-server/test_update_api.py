#!/usr/bin/env python3
"""kwaf_update_api 离线单元测试（不访问外网）。"""
import json
import os
import tempfile
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
import urllib.request
import urllib.error

import kwaf_update_api as api


class VersionTest(unittest.TestCase):
    def test_semver_compare(self):
        self.assertTrue(api.is_newer("v26.4.2", "26.4.1"))
        self.assertTrue(api.is_newer("v27.1.0", "26.4.1"))
        self.assertTrue(api.is_newer("26.5.0", "26.4.9"))
        self.assertFalse(api.is_newer("v26.4.1", "26.4.1"))
        self.assertFalse(api.is_newer("26.4.0", "26.4.1"))
        self.assertTrue(api.is_newer("26.4.1", "26.4.1-rc.1"))
        self.assertFalse(api.is_newer("bad", "26.4.1"))


class CacheAndHttpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fake_gh_hits = 0

        outer = self

        class FakeGH(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.fake_gh_hits += 1
                if self.path.endswith(".sha256"):
                    body = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  kwaf-bt-plugin-amd64.zip\n"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                rel = {
                    "tag_name": "v26.4.2",
                    "name": "KWAF v26.4.2",
                    "body": "## 更新内容\n- 测试发布",
                    "html_url": "https://example.invalid/releases/tag/v26.4.2",
                    "published_at": "2027-01-01T00:00:00Z",
                    "draft": False,
                    "prerelease": False,
                    "assets": [
                        {"name": "kwaf-bt-plugin-amd64.zip", "size": 123, "browser_download_url": "https://example.invalid/a.zip"},
                        {"name": "kwaf-bt-plugin-amd64.zip.sha256", "size": 80, "browser_download_url": "http://127.0.0.1:%d/a.zip.sha256" % self.server.server_port},
                    ],
                }
                body = json.dumps(rel).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", '"abc123"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.gh = HTTPServer(("127.0.0.1", 0), FakeGH)
        threading.Thread(target=self.gh.serve_forever, daemon=True).start()
        gh_base = "http://127.0.0.1:%d" % self.gh.server_port

        # 用本地假 GitHub 替换 opener 请求地址
        cache = api.GitHubReleaseCache({
            "repo": "cocode-kumastudio/KWAF",
            "data_dir": self.tmp.name,
            "cache_ttl_sec": 300,
            "fetch_timeout_sec": 3,
        })
        orig_open = cache._opener.open

        def fake_open(req, timeout=3):
            new_url = req.full_url.replace("https://api.github.com", gh_base)
            new_req = urllib.request.Request(new_url, headers=dict(req.header_items()))
            return orig_open(new_req, timeout=timeout)

        cache._opener.open = fake_open
        self.cache = cache
        self.cache.refresh(force=True)

        limiter = api.RateLimiter(1000)
        self.httpd = HTTPServer(("127.0.0.1", 0), api.make_handler(self.cache, limiter))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.httpd.server_port

    def tearDown(self):
        self.httpd.shutdown()
        self.gh.shutdown()
        self.tmp.cleanup()

    def get_json(self, path):
        with urllib.request.urlopen(self.base + path, timeout=3) as r:
            return r.status, dict(r.headers), json.loads(r.read().decode())

    def test_check_endpoint_and_cache(self):
        before_hits = self.fake_gh_hits
        st, hdrs, d = self.get_json("/api/update/check?current=26.4.1")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("Access-Control-Allow-Origin"), "*")
        self.assertTrue(d["update_available"])
        self.assertEqual(d["latest_version"], "26.4.2")
        self.assertEqual(d["packages"]["plugin_amd64"], "https://example.invalid/a.zip")
        # 缓存未过期时请求不再打上游
        self.assertEqual(self.fake_gh_hits, before_hits)

        st, _, d2 = self.get_json("/api/update/check?current=v26.4.2")
        self.assertFalse(d2["update_available"])

        # 磁盘持久化可被新实例直接读取
        c2 = api.GitHubReleaseCache({"data_dir": self.tmp.name, "cache_ttl_sec": 300})
        self.assertIsNotNone(c2.check_response("26.4.0"))

    def test_stale_fallback_when_github_fails(self):
        self.cache.fetched_at = time.time() - 9999

        def broken(*a, **kw):
            raise OSError("network down")

        self.cache._opener.open = broken
        ok = self.cache.refresh(force=True)
        self.assertFalse(ok)
        d = self.cache.check_response("26.4.0")
        self.assertTrue(d["stale"])
        self.assertEqual(d["source"], "stale-cache")
        self.assertTrue(d["update_available"])

    def test_bad_param_rejected_and_latest_schema(self):
        try:
            urllib.request.urlopen(self.base + "/api/update/check?current=bad%20ver", timeout=3)
            self.fail("expected 400")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)
        st, _, d = self.get_json("/api/releases/latest")
        self.assertEqual(st, 200)
        self.assertEqual(d["tag_name"], "v26.4.2")
        self.assertTrue(d["assets"][0].get("sha256", "").startswith("01234567"))
        st, _, h = self.get_json("/api/health")
        self.assertTrue(h["has_cache"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
