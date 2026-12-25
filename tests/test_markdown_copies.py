"""Tests for llms.txt and the Markdown copies of the manual, setup, disclaimer and trust pages."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import build

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://credactor.dev"
REPO = "https://github.com/rxb06/credactor"


class MarkdownCopyUnitTests(unittest.TestCase):
    def copy(self, text: str, source_rel: str = "docs/setup.md") -> str:
        return build.markdown_copy_of_tool_doc(text, source_rel, repo_url=REPO, tag="v2.7.5", site_url=SITE)

    def test_relative_links_become_absolute_site_urls(self) -> None:
        out = self.copy("See [the manual](manual.md#dry-run) and [`--ci`](ci_integration.md).\n")
        self.assertIn("](https://credactor.dev/docs/manual/#dry-run)", out)
        self.assertIn("[`--ci`](https://credactor.dev/docs/ci/)", out)

    def test_code_is_left_alone(self) -> None:
        text = "Inline `[x](manual.md)` stays.\n\n```\n[y](setup.md)\n```\n"
        out = self.copy(text)
        self.assertIn("`[x](manual.md)`", out)
        self.assertIn("[y](setup.md)", out)

    def test_reference_definitions_and_anchors(self) -> None:
        out = self.copy("[Setup][s] and [here](#requirements)\n\n[s]: setup.md\n")
        self.assertIn("[s]: https://credactor.dev/docs/setup/", out)
        self.assertIn("](#requirements)", out)

    def test_unmapped_link_fails(self) -> None:
        with self.assertRaises(build.BuildError):
            self.copy("[nope](unknown.md)\n")

    def test_header_names_source_and_web_version(self) -> None:
        out = self.copy("# Setup\n")
        self.assertTrue(out.startswith("> Credactor 2.7.5 documentation, from `docs/setup.md` at v2.7.5."))
        self.assertIn("https://credactor.dev/docs/setup/", out.splitlines()[0])


class MarkdownCopyBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out_dir = Path(cls._tmp.name) / "dist"
        build.build_site(ROOT, cls.out_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_files_exist(self) -> None:
        for rel in ("llms.txt", "trust.md", "docs/manual.md", "docs/setup.md", "docs/disclaimer.md"):
            self.assertTrue((self.out_dir / rel).is_file(), rel)

    def test_llms_txt_lists_the_markdown_copies(self) -> None:
        text = (self.out_dir / "llms.txt").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Credactor\n\n> "))
        for md in ("/docs/manual.md", "/docs/setup.md", "/trust.md", "/docs/disclaimer.md"):
            self.assertIn(SITE + md, text)

    def test_tool_doc_copies_have_no_relative_links(self) -> None:
        for rel in ("docs/manual.md", "docs/setup.md", "docs/disclaimer.md"):
            text = (self.out_dir / rel).read_text(encoding="utf-8")
            prose = re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)
            prose = re.sub(r"`[^`]*`", "", prose)
            self.assertNotRegex(prose, r"\]\((?!https?://|mailto:|#)", rel)

    def test_trust_markdown_matches_the_page(self) -> None:
        md = (self.out_dir / "trust.md").read_text(encoding="utf-8")
        html_page = (self.out_dir / "trust" / "index.html").read_text(encoding="utf-8")
        version = build.load_config(ROOT)["tool"]["version"]
        modules = len(list((ROOT / "tool" / "credactor").glob("*.py")))
        self.assertIn(f"# Verify release {version} yourself", md)
        self.assertIn(f"$ pip download --no-deps --only-binary=:all: credactor=={version}", md)
        self.assertIn(f"| **Total ({modules} modules)** |", md)
        self.assertIn("## The playground runs the same file", md)
        prose = re.sub(r"^```.*?^```", "", md, flags=re.M | re.S)
        self.assertNotRegex(prose, r"<[a-z]", "HTML left in trust.md")
        for h2 in re.findall(r'<h2 id="[^"]+">([^<]+?) <a', html_page):
            self.assertIn("## " + h2, md)

    def test_html_pages_point_to_their_markdown_copy(self) -> None:
        for route, md in build.MARKDOWN_ALTERNATES.items():
            page = (self.out_dir / route.strip("/") / "index.html").read_text(encoding="utf-8")
            self.assertIn(f'<link rel="alternate" type="text/markdown" href="{md}">', page)
        home = (self.out_dir / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('type="text/markdown"', home)

    def test_broken_plain_text_link_fails(self) -> None:
        bad = self.out_dir / "bad.md"
        bad.write_text("see https://credactor.dev/docs/missing/\n", encoding="utf-8")
        try:
            with self.assertRaises(build.BuildError):
                build.check_plain_text_links(self.out_dir, SITE, [bad])
        finally:
            bad.unlink()


if __name__ == "__main__":
    unittest.main()
