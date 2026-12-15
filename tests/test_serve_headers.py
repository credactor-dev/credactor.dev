"""Tests for _headers parsing, Cloudflare detach semantics, serve.py, and security.txt."""

from __future__ import annotations

import datetime
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import build
from scripts import serve

REPO_ROOT = Path(__file__).resolve().parent.parent


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ServeHeaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dist_dir = Path(cls._tmp.name) / "dist"
        build.build_site(REPO_ROOT, cls.dist_dir)
        cls.httpd = serve.create_server(cls.dist_dir, cls.dist_dir / "_headers", "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.opener = urllib.request.build_opener(NoRedirect())

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls._tmp.cleanup()

    def _fetch(self, path: str, host: str | None = None) -> tuple[int, dict[str, list[str]], bytes]:
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url, headers={"Host": host} if host else {})
        try:
            with self.opener.open(req) as resp:
                hdrs: dict[str, list[str]] = {}
                for k, v in resp.headers.items():
                    hdrs.setdefault(k.lower(), []).append(v)
                return resp.status, hdrs, resp.read()
        except urllib.error.HTTPError as err:
            try:
                hdrs = {}
                for k, v in err.headers.items():
                    hdrs.setdefault(k.lower(), []).append(v)
                return err.code, hdrs, err.read()
            finally:
                err.close()

    def test_root_gets_single_strict_csp_and_security_headers(self) -> None:
        status, hdrs, _ = self._fetch("/")
        self.assertEqual(status, 200)
        csps = hdrs.get("content-security-policy", [])
        self.assertEqual(len(csps), 1)
        self.assertNotIn("wasm-unsafe-eval", csps[0])
        self.assertNotIn("unsafe-inline", csps[0])
        self.assertIn("default-src 'none'", csps[0])
        self.assertEqual(hdrs.get("x-frame-options"), ["DENY"])
        self.assertEqual(hdrs.get("x-content-type-options"), ["nosniff"])
        self.assertEqual(hdrs.get("cross-origin-opener-policy"), ["same-origin"])
        self.assertEqual(hdrs.get("cross-origin-resource-policy"), ["same-origin"])

    def test_try_and_worker_get_single_playground_csp(self) -> None:
        for path in ("/try/", "/try/worker.js"):
            status, hdrs, _ = self._fetch(path)
            self.assertEqual(status, 200, path)
            csps = hdrs.get("content-security-policy", [])
            self.assertEqual(len(csps), 1, path)
            self.assertIn("'wasm-unsafe-eval'", csps[0], path)
            self.assertIn("worker-src 'self'", csps[0], path)
            self.assertNotIn(",", csps[0].replace("default-src", ""))  # not comma-joined twice
            self.assertEqual(csps[0].count("default-src"), 1, path)

    def test_wasm_mime_type_and_immutable_cache(self) -> None:
        status, hdrs, _ = self._fetch("/vendor/pyodide/314.0.8/pyodide.asm.wasm")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("content-type"), ["application/wasm"])
        self.assertEqual(hdrs.get("cache-control"), ["public, max-age=31536000, immutable"])

    def test_preview_host_noindex_header_rule(self) -> None:
        rules = serve.parse_headers_file((REPO_ROOT / "_headers").read_text(encoding="utf-8"))
        prod_hdrs = dict(serve.resolve_headers_for_path(rules, "/", host="credactor.dev"))
        self.assertNotIn("X-Robots-Tag", prod_hdrs)
        preview_hdrs = dict(serve.resolve_headers_for_path(rules, "/", host="abc123.credactor-dev.pages.dev"))
        self.assertEqual(preview_hdrs.get("X-Robots-Tag"), "noindex")

    def test_404_and_security_txt(self) -> None:
        status, _, body = self._fetch("/missing-page?probe=ignored")
        self.assertEqual(status, 404)
        self.assertNotIn(b"probe", body)

        status, _, sec_body = self._fetch("/.well-known/security.txt")
        self.assertEqual(status, 200)
        text = sec_body.decode("utf-8")
        advisory_idx = text.index("https://github.com/rxb06/credactor/security/advisories/new")
        email_idx = text.index("mailto:security@credactor.dev")
        self.assertLess(advisory_idx, email_idx)
        self.assertIn("Canonical: https://credactor.dev/.well-known/security.txt", text)

        fixed_txt = build.build_security_txt(
            build.load_config(REPO_ROOT),
            today=datetime.date(2026, 12, 14),
        )
        self.assertIn("Expires: 2027-12-14T00:00:00Z", fixed_txt)


if __name__ == "__main__":
    unittest.main()
