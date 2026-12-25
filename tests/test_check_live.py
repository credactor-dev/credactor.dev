"""Tests for scripts/check_live.py against local serve.py."""

from __future__ import annotations

import datetime
import tempfile
import threading
import unittest
from pathlib import Path

import build
from scripts import check_live, serve

REPO_ROOT = Path(__file__).resolve().parent.parent
PYODIDE_VERSION, TOOL_VERSION, DOWNLOAD_MB = check_live._load_site_defaults(REPO_ROOT)


def check(url: str, **kwargs) -> list[str]:
    return check_live.check_live_site(
        url, pyodide_version=PYODIDE_VERSION, tool_version=TOOL_VERSION, **kwargs
    )


class CheckLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dist_dir = Path(self._tmp.name) / "dist"
        build.build_site(REPO_ROOT, self.dist_dir)
        self.httpd = serve.create_server(self.dist_dir, self.dist_dir / "_headers", "127.0.0.1", 0)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._tmp.cleanup()

    def test_check_live_passes_against_serve_py(self) -> None:
        errors = check(self.base_url, expected_download_mb=DOWNLOAD_MB)
        self.assertEqual(errors, [])

    def test_check_live_catches_download_label_mismatch(self) -> None:
        errors = check(self.base_url, expected_download_mb=14)
        self.assertTrue(any(f"download label shows {DOWNLOAD_MB} MB" in e for e in errors), errors)

    def test_check_live_catches_compressed_transfer_mismatch(self) -> None:
        orig_end_headers = serve.HeaderEnforcingHandler.end_headers

        class CompressedHandler(serve.HeaderEnforcingHandler):
            def end_headers(self) -> None:
                if self.path.startswith("/vendor/"):
                    self.send_header("Content-Encoding", "gzip")
                orig_end_headers(self)

        import functools
        import http.server

        rules = serve.parse_headers_file((self.dist_dir / "_headers").read_text(encoding="utf-8"))
        handler = functools.partial(CompressedHandler, directory=str(self.dist_dir), header_rules=rules)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            # Uncompressed vendor assets served with Content-Encoding: gzip total ~14 MB, about twice what the label says.
            errors = check(f"http://127.0.0.1:{srv.server_address[1]}", expected_download_mb=DOWNLOAD_MB)
            self.assertTrue(any("compressed transfer is" in e for e in errors), errors)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_check_live_fails_when_security_txt_expires_soon(self) -> None:
        sec_path = self.dist_dir / ".well-known" / "security.txt"
        soon = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=15)).date()
        text = sec_path.read_text(encoding="utf-8")
        lines = [
            f"Expires: {soon.isoformat()}T00:00:00Z" if ln.startswith("Expires:") else ln
            for ln in text.splitlines()
        ]
        sec_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        errors = check(self.base_url)
        self.assertTrue(any("Expires too soon" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
