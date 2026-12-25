"""Build, worker, manifest, asset weight, and safety checks for the browser playground."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

import build

ROOT = Path(__file__).resolve().parent.parent


class PlaygroundBuildChecksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out_dir = Path(cls._tmp.name) / "dist"
        cls.config = build.load_config(ROOT)
        build.build_site(ROOT, cls.out_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_sample_templates_exist_and_manifest_matches(self) -> None:
        expected = ["config.py", "settings.yaml", ".env.production", "README.txt", ".credactorignore"]
        for name in expected:
            self.assertTrue((ROOT / "samples" / name).is_file(), f"Missing sample {name}")

        manifest = json.loads((self.out_dir / "samples" / "manifest.json").read_text(encoding="utf-8"))
        actual_paths = [entry["path"] for entry in manifest["files"]]
        self.assertEqual(actual_paths, expected)
        for entry in manifest["files"]:
            self.assertIn("content", entry)
            self.assertGreater(len(entry["content"]), 0)

    def test_built_worker_embeds_lockfile_sha256_and_pyodide_version(self) -> None:
        lock_doc = json.loads((ROOT / "vendor" / "VENDOR.lock").read_text(encoding="utf-8"))
        wheel_sha = lock_doc["credactor_wheel"]["sha256"]
        pyodide_ver = lock_doc["pyodide"]["version"]

        worker_text = (self.out_dir / "try" / "worker.js").read_text(encoding="utf-8")
        self.assertIn(wheel_sha, worker_text)
        self.assertIn(pyodide_ver, worker_text)
        self.assertNotIn("__PYODIDE_VERSION__", worker_text)
        self.assertNotIn("__WHEEL_FILENAME__", worker_text)
        self.assertNotIn("__WHEEL_SHA256__", worker_text)

    def test_page_loads_the_worker_by_content_hash(self) -> None:
        worker = (self.out_dir / "try" / "worker.js").read_bytes()
        digest = hashlib.sha256(worker).hexdigest()[:8]
        (built_js,) = (self.out_dir / "static" / "js").glob("try.*.js")
        text = built_js.read_text(encoding="utf-8")
        self.assertIn(f'var WORKER_URL = "/try/worker.js?v={digest}";', text)
        self.assertNotIn("__WORKER_HASH__", text)
        self.assertIn("msg.credactorVersion !== app.dataset.version", text)

    def test_try_script_only_loaded_on_try_page_with_sri(self) -> None:
        try_html = (self.out_dir / "try" / "index.html").read_text(encoding="utf-8")
        home_html = (self.out_dir / "index.html").read_text(encoding="utf-8")

        match = re.search(
            r'<script defer src="(/static/js/try\.[0-9a-f]{8}\.js)" integrity="(sha384-[^"]+)">',
            try_html,
        )
        self.assertIsNotNone(match, "Expected hashed try.js with sha384 SRI on /try/")
        rel_js = match.group(1).lstrip("/")
        self.assertTrue((self.out_dir / rel_js).is_file())
        self.assertNotRegex(home_html, r"/static/js/try\.[0-9a-f]{8}\.js")

    def test_try_first_load_under_200kb_and_js_safe_patterns(self) -> None:
        auditor = build._DistHTMLAuditor()
        try_html_path = self.out_dir / "try" / "index.html"
        auditor.feed(try_html_path.read_text(encoding="utf-8"))
        auditor.close()

        total_bytes = build._measure_page_first_load_bytes(
            self.out_dir, "/try/", try_html_path, auditor
        )
        self.assertLessEqual(total_bytes, build.HOME_FIRST_LOAD_BUDGET_BYTES)

        try_js_text = (ROOT / "static" / "js" / "try.js").read_text(encoding="utf-8")
        for forbidden in ("localStorage", "indexedDB", "http://", "https://"):
            self.assertNotIn(forbidden, try_js_text, f"Forbidden construct {forbidden!r} in try.js")

    def test_site_scripts_never_build_html_or_code_from_strings(self) -> None:
        scripts = [
            ROOT / "static" / "js" / "try.js",
            ROOT / "static" / "js" / "site.js",
            ROOT / "static" / "js" / "theme.js",
            ROOT / "try" / "worker.js",
        ]
        for path in scripts:
            text = path.read_text(encoding="utf-8")
            for forbidden in (
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "createContextualFragment",
                "DOMParser",
                "srcdoc",
                "document.write",
                "eval(",
                "new Function",
                "setTimeout(\"",
                "setInterval(\"",
            ):
                self.assertNotIn(forbidden, text, f"Forbidden construct {forbidden!r} in {path.name}")

    def test_try_page_requires_trusted_types(self) -> None:
        meta = re.compile(
            r'<meta http-equiv="Content-Security-Policy" content="script-src \'self\'; '
            r"require-trusted-types-for 'script'; trusted-types credactor-worker\">"
        )
        try_html = (self.out_dir / "try" / "index.html").read_text(encoding="utf-8")
        head = try_html.split("<script", 1)[0]
        self.assertRegex(head, meta, "The Trusted Types policy must come before any script on /try/")
        self.assertNotRegex((self.out_dir / "index.html").read_text(encoding="utf-8"), meta)
        try_js_text = (ROOT / "static" / "js" / "try.js").read_text(encoding="utf-8")
        self.assertEqual(try_js_text.count("createPolicy("), 1)
        self.assertIn('createPolicy("credactor-worker"', try_js_text)

    def test_worker_python_code_is_constant(self) -> None:
        worker = (ROOT / "try" / "worker.js").read_text(encoding="utf-8")
        # Every runPython call takes a fixed string; page data only reaches
        # Python as values in the namespace.
        calls = re.findall(r"runPython\(\s*([^,)\s]+)", worker)
        self.assertEqual(len(calls), 3, calls)
        self.assertEqual(calls[-1], "RUN_CODE")
        self.assertIn("extractDir: sitePackages", worker)
        block = worker.split("var RUN_CODE = [", 1)[1].split('].join("\\n");', 1)[0]
        for line in block.splitlines():
            stripped = line.strip()
            if stripped:
                self.assertRegex(stripped, r'^"(?:[^"\\]|\\.)*",?$', f"Non-literal line in RUN_CODE: {line}")
        self.assertIn("sys.path[:] = [p for p in sys.path if p not in ('', '.')]", worker)

    def test_worker_guards_project_config_init_order_and_output_size(self) -> None:
        worker = (ROOT / "try" / "worker.js").read_text(encoding="utf-8")
        # Global pyodide reference is published only after hash check and sys.path lockdown.
        load_idx = worker.index("var runtime = await loadPyodide(")
        verify_idx = worker.index("actualSha !== EXPECTED_WHEEL_SHA256")
        publish_idx = worker.index("pyodide = runtime;")
        self.assertLess(load_idx, verify_idx)
        self.assertLess(verify_idx, publish_idx)
        # .credactor.toml [ingest] and oversized replacement are rejected inside RUN_CODE.
        self.assertIn("if 'ingest' in data:", worker)
        self.assertIn("len(rep) > _max_replacement_len", worker)
        self.assertIn("updated_bytes > _updated_limit", worker)
        # A run leaves nothing from the files behind in Python's caches.
        cleanup = worker.split('"finally:"', 1)[1]
        for step in ("_clog.configure(False)", "re.purge()", "cache_clear()", "_files.clear()", "del _run", "gc.collect()"):
            self.assertIn(step, cleanup)

    def test_mask_mode_is_refused_and_explained(self) -> None:
        # Mask mode needs an answer at a terminal, so the page must not offer it.
        try_html = (self.out_dir / "try" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('value="mask"', try_html)
        self.assertIn('href="/docs/manual/#partial-mask"', try_html)
        worker = (ROOT / "try" / "worker.js").read_text(encoding="utf-8")
        self.assertIn('mode !== "env" && mode !== "custom"', worker)

    def test_try_ui_enforces_editor_maxlength_and_bounded_results(self) -> None:
        try_html = (self.out_dir / "try" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="try-editor"', try_html)
        self.assertIn('maxlength="1048576"', try_html)
        try_js = (ROOT / "static" / "js" / "try.js").read_text(encoding="utf-8")
        self.assertIn('var SAMPLES_URL = "/samples/manifest.json";', try_js)
        self.assertIn('var WORKER_URL = "/try/worker.js?v=__WORKER_HASH__";', try_js)
        self.assertIn("totalFileBytesExceed(clean.updatedFiles, MAX_UPDATED_BYTES)", try_js)
        self.assertIn("isValidPath(bak.path, MAX_PATH_LENGTH + 20)", try_js)

    def test_try_page_uses_configured_download_mb_and_validates_bounds(self) -> None:
        try_html = (self.out_dir / "try" / "index.html").read_text(encoding="utf-8")
        download_mb = self.config["playground"]["download_mb"]
        self.assertIn(
            f"Python (about {download_mb} MB) downloads when you first press Run.", try_html
        )
        for bad_val in (0, True, 999):
            bad_cfg = {
                "playground": {
                    "pyodide_version": self.config["playground"]["pyodide_version"],
                    "download_mb": bad_val,
                }
            }
            with self.assertRaises(build.BuildError):
                build._read_vendor_lock(ROOT, bad_cfg)


if __name__ == "__main__":
    unittest.main()
