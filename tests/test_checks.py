"""Deliberately broken fixtures for every build verification check."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import build

REPO_ROOT = Path(__file__).resolve().parent.parent


class BuildChecksFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._base_tmp = tempfile.TemporaryDirectory()
        cls.base_root = Path(cls._base_tmp.name) / "site"
        cls.base_dist = cls.base_root / "dist"

        # Construct lightweight copy of repo with symlinks for tool/ and vendor/
        cls.base_root.mkdir()
        for item in REPO_ROOT.iterdir():
            if item.name in (".git", ".venv", ".local", "dist", "__pycache__"):
                continue
            dest = cls.base_root / item.name
            if item.name in ("tool", "vendor"):
                dest.symlink_to(item)
            elif item.is_dir():
                shutil.copytree(item, dest)
            else:
                shutil.copy2(item, dest)

        cls.config = build.load_config(cls.base_root)
        _, cls.parser_options = build.extract_parser_flags(cls.base_root / "tool")
        build.build_site(cls.base_root, cls.base_dist)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._base_tmp.cleanup()

    def _clone_fixture(self) -> tuple[tempfile.TemporaryDirectory, Path, Path]:
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name) / "site"
        root.mkdir()
        for item in self.base_root.iterdir():
            dest = root / item.name
            if item.name in ("tool",):
                dest.symlink_to(item.resolve())
            elif item.name == "vendor":
                # Keep real vendor/ copy only if mutating vendor; symlink otherwise unless needed
                dest.symlink_to(item.resolve())
            elif item.name == "dist":
                dist_dest = dest
                dist_dest.mkdir()
                for d_item in item.iterdir():
                    if d_item.name == "vendor":
                        (dist_dest / "vendor").symlink_to(d_item.resolve())
                    elif d_item.is_dir():
                        shutil.copytree(d_item, dist_dest / d_item.name)
                    else:
                        shutil.copy2(d_item, dist_dest / d_item.name)
            elif item.is_dir():
                shutil.copytree(item, dest)
            else:
                shutil.copy2(item, dest)
        return tmp, root, root / "dist"

    def _inject_home(self, dist: Path, marker: str, replacement: str) -> None:
        home = dist / "index.html"
        html_text = home.read_text(encoding="utf-8")
        self.assertIn(marker, html_text)
        home.write_text(html_text.replace(marker, replacement, 1), encoding="utf-8")

    def test_baseline_passes(self) -> None:
        build.run_build_checks(self.base_root, self.base_dist, self.config, self.parser_options)

    def test_broken_internal_link_fails(self) -> None:
        tmp, root, dist = self._clone_fixture()
        try:
            self._inject_home(dist, "</body>", '<a href="/missing-route/">Broken</a></body>')
            with self.assertRaisesRegex(build.BuildError, "Broken internal link"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

    def test_broken_internal_anchor_fails(self) -> None:
        tmp, root, dist = self._clone_fixture()
        try:
            self._inject_home(dist, "</body>", '<a href="/docs/manual/#nonexistent-heading">Bad</a></body>')
            with self.assertRaisesRegex(build.BuildError, "Broken internal anchor"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

    def test_unknown_credactor_flag_fails_while_other_tools_pass(self) -> None:
        tmp, root, dist = self._clone_fixture()
        try:
            # Other CLI tools with flags not in credactor parser must pass
            self._inject_home(
                dist,
                "</body>",
                "<pre><code>gitleaks dir . -f json -r gl.json\n"
                "trufflehog filesystem --no-verification .\n"
                "pip install --require-hashes -r requirements.txt\n"
                "git diff --cached</code></pre></body>",
            )
            build.run_build_checks(root, dist, self.config, self.parser_options)

            # Unknown credactor flag must fail
            self._inject_home(
                dist,
                "</body>",
                "<pre><code>credactor --invented-flag .</code></pre></body>",
            )
            with self.assertRaisesRegex(build.BuildError, "Unknown credactor flag"):
                build.run_build_checks(root, dist, self.config, self.parser_options)

            # python -m credactor with bad flag also caught
            self._inject_home(
                dist,
                "credactor --invented-flag .",
                "python -m credactor --bogus .",
            )
            with self.assertRaisesRegex(build.BuildError, "Unknown credactor flag"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

    def test_tampered_vendor_file_fails(self) -> None:
        tmp, root, dist = self._clone_fixture()
        try:
            (root / "vendor").unlink()
            shutil.copytree(REPO_ROOT / "vendor", root / "vendor")
            (root / "vendor" / "pyodide" / "314.0.8" / "pyodide.js").write_text("// tampered\n", encoding="utf-8")
            with self.assertRaisesRegex(build.BuildError, "Vendor verification failed"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

    def test_third_party_resource_loads_fail(self) -> None:
        cases = [
            ("html_script", lambda r, d: self._inject_home(d, "</head>", '<script src="https://cdn.example/x.js"></script></head>')),
            ("html_stylesheet", lambda r, d: self._inject_home(d, "</head>", '<link rel="stylesheet" href="https://fonts.example/css"></head>')),
            ("css_url", lambda r, d: next((d / "static" / "css").glob("*.css")).write_text("body{background:url(https://evil.example/bg.png)}", encoding="utf-8")),
            ("js_fetch", lambda r, d: next((d / "static" / "js").glob("site.*.js")).write_text('fetch("https://tracker.example/ping");', encoding="utf-8")),
            ("worker_importScripts", lambda r, d: (d / "try" / "worker.js").write_text('importScripts("https://cdn.example/py.js");', encoding="utf-8")),
        ]
        for label, mutator in cases:
            with self.subTest(case=label):
                tmp, root, dist = self._clone_fixture()
                try:
                    mutator(root, dist)
                    with self.assertRaisesRegex(build.BuildError, "Third-party"):
                        build.run_build_checks(root, dist, self.config, self.parser_options)
                finally:
                    tmp.cleanup()

    def test_csp_hygiene_violations_fail(self) -> None:
        cases = [
            ("inline_script", "<script>console.log(1)</script></body>"),
            ("inline_handler", '<button type="button" onclick="x()">Hi</button></body>'),
            ("inline_style", '<p style="color:red">Bad</p></body>'),
            ("javascript_url", '<a href="javascript:alert(1)">Bad</a></body>'),
        ]
        for label, snippet in cases:
            with self.subTest(case=label):
                tmp, root, dist = self._clone_fixture()
                try:
                    self._inject_home(dist, "</body>", snippet)
                    with self.assertRaisesRegex(build.BuildError, "CSP hygiene violation"):
                        build.run_build_checks(root, dist, self.config, self.parser_options)
                finally:
                    tmp.cleanup()

    def test_html_metadata_and_duplicate_id_checks_fail(self) -> None:
        # Duplicate id
        tmp, root, dist = self._clone_fixture()
        try:
            self._inject_home(dist, "</body>", '<div id="dup">A</div><div id="dup">B</div></body>')
            with self.assertRaisesRegex(build.BuildError, "Duplicate id"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

        # Missing title
        tmp, root, dist = self._clone_fixture()
        try:
            home = dist / "index.html"
            home.write_text(home.read_text().replace("<title>", "<title></title><span data-x=\"", 1).replace("</title>", "", 1))
            # Cleaner rewrite:
            txt = (self.base_dist / "index.html").read_text()
            import re
            home.write_text(re.sub(r"<title>.*?</title>", "<title></title>", txt))
            with self.assertRaisesRegex(build.BuildError, "<title>"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

        # Two h1s
        tmp, root, dist = self._clone_fixture()
        try:
            self._inject_home(dist, "</body>", "<h1>Extra</h1></body>")
            with self.assertRaisesRegex(build.BuildError, "Expected 1 <h1>"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

        # Missing canonical
        tmp, root, dist = self._clone_fixture()
        try:
            home = dist / "index.html"
            home.write_text(home.read_text().replace('rel="canonical"', 'rel="alternate"'))
            with self.assertRaisesRegex(build.BuildError, "canonical"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

    def test_font_glyph_coverage_check_catches_missing_glyph(self) -> None:
        tmp, root, dist = self._clone_fixture()
        try:
            fonts_dir = dist / "static" / "fonts"
            fonts_dir.mkdir(parents=True, exist_ok=True)
            (fonts_dir / "testfont.woff2").write_bytes(b"wOF2dummy")
            # Supply cmap missing uppercase 'C'
            partial_cmap = {cp for cp in range(33, 127) if cp != ord("C")}
            with self.assertRaisesRegex(build.BuildError, "Font glyph coverage"):
                build.run_build_checks(
                    root,
                    dist,
                    self.config,
                    self.parser_options,
                    font_cmap_reader=lambda _p: partial_cmap,
                )
        finally:
            tmp.cleanup()

    def test_weight_budgets_fail_when_exceeded(self) -> None:
        # CSS > 20 KB
        tmp, root, dist = self._clone_fixture()
        try:
            css_file = next((dist / "static" / "css").glob("*.css"))
            css_file.write_text("/* pad */\n" * 2200, encoding="utf-8")
            with self.assertRaisesRegex(build.BuildError, "CSS uncompressed size"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

        # Non-try JS > 10 KB
        tmp, root, dist = self._clone_fixture()
        try:
            js_file = next((dist / "static" / "js").glob("site.*.js"))
            js_file.write_text("// pad\n" * 1600, encoding="utf-8")
            with self.assertRaisesRegex(build.BuildError, "Non-playground JS size"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()

        # Home page > 200 KB
        tmp, root, dist = self._clone_fixture()
        try:
            (dist / "index.html").write_text(
                (dist / "index.html").read_text().replace("</body>", ("a " * 110000) + "</body>"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(build.BuildError, "Home first-load weight"):
                build.run_build_checks(root, dist, self.config, self.parser_options)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
