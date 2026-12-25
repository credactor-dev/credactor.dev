"""Unit tests for Markdown rendering, GitHub slugger, link rewriting, code blocks, and shortcodes."""

from __future__ import annotations

import unittest
from pathlib import Path

from markdown_it import MarkdownIt

import build

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tool"


class SluggerTests(unittest.TestCase):
    def test_github_slug_rules(self) -> None:
        seen: dict[str, int] = {}
        self.assertEqual(build.github_slug("Flag combinations & precedence", seen), "flag-combinations--precedence")
        self.assertEqual(build.github_slug("Detection & severity", seen), "detection--severity")
        self.assertEqual(build.github_slug("Multi-line findings", seen), "multi-line-findings")
        self.assertEqual(build.github_slug("1. First scan of a repo", seen), "1-first-scan-of-a-repo")
        self.assertEqual(build.github_slug("Security", seen), "security")
        self.assertEqual(build.github_slug("Security", seen), "security-1")
        self.assertEqual(build.github_slug("Security", seen), "security-2")
        self.assertEqual(build.github_slug("2.7.5 - 2026-10-22", seen), "275---2026-10-22")

    def test_every_heading_and_anchor_in_real_tool_docs(self) -> None:
        cfg = build.load_config(REPO_ROOT)
        docs = build.render_all_tool_docs(REPO_ROOT, cfg)
        self.assertEqual(len(docs), 9)

        md = MarkdownIt("commonmark", {"html": False}).enable("table")
        total_headings = 0
        for site_path, rendered in docs.items():
            source = (TOOL_DIR / rendered.source_rel).read_text(encoding="utf-8")
            if rendered.source_rel == "CHANGELOG.md":
                source = build.EMPTY_UNRELEASED_RE.sub("", source)
            raw_tokens = md.parse(source)
            md_heading_count = sum(1 for t in raw_tokens if t.type == "heading_open")
            self.assertEqual(len(rendered.headings), md_heading_count)
            total_headings += md_heading_count
            for h in rendered.headings:
                self.assertIn(f'id="{h.slug}"', rendered.html)
                self.assertIn(f'href="#{h.slug}"', rendered.html)
                self.assertIn(h.slug, rendered.heading_ids)

        self.assertGreater(total_headings, 150)
        changelog = docs["/changelog/"]
        self.assertIn("v2.7.5", changelog.heading_ids)
        self.assertIn('id="v2.7.5"', changelog.html)
        self.assertNotIn("[Unreleased]", changelog.html)

    def test_only_an_empty_unreleased_section_is_dropped(self) -> None:
        strip = build.EMPTY_UNRELEASED_RE.sub
        release = "## [2.0.0] - 2026-01-01\n\n- A.\n"
        self.assertEqual(strip("", "# C\n\n## [Unreleased]\n\n" + release), "# C\n\n" + release)
        kept = "## [Unreleased]\n\n- New.\n\n" + release
        self.assertEqual(strip("", kept), kept)


class LinkMapTests(unittest.TestCase):
    def test_relative_and_blob_main_links(self) -> None:
        repo = "https://github.com/rxb06/credactor"
        tag = "v2.7.5"
        self.assertEqual(
            build.rewrite_doc_link("setup.md", "docs/manual.md", repo, tag, TOOL_DIR),
            ("/docs/setup/", True),
        )
        self.assertEqual(
            build.rewrite_doc_link("../CONTRIBUTING.md#running-tests", "docs/setup.md", repo, tag, TOOL_DIR),
            ("/docs/contributing/#running-tests", True),
        )
        self.assertEqual(
            build.rewrite_doc_link("docs/security.md#known-limitations", "SECURITY.md", repo, tag, TOOL_DIR),
            ("/docs/security-model/#known-limitations", True),
        )
        self.assertEqual(
            build.rewrite_doc_link("../LICENSE", "docs/DISCLAIMER.md", repo, tag, TOOL_DIR),
            ("https://github.com/rxb06/credactor/blob/v2.7.5/LICENSE", False),
        )
        self.assertEqual(
            build.rewrite_doc_link(
                "https://github.com/rxb06/credactor/blob/main/docs/manual.md#synopsis",
                "docs/examples.md",
                repo,
                tag,
                TOOL_DIR,
            ),
            ("/docs/manual/#synopsis", True),
        )
        self.assertEqual(
            build.rewrite_doc_link(
                "https://github.com/rxb06/credactor/blob/main/scripts/audit_wheel.py",
                "docs/setup.md",
                repo,
                tag,
                TOOL_DIR,
            ),
            ("https://github.com/rxb06/credactor/blob/v2.7.5/scripts/audit_wheel.py", False),
        )

    def test_unmapped_relative_link_fails(self) -> None:
        with self.assertRaises(build.BuildError):
            build.rewrite_doc_link(
                "unknown_page.md",
                "docs/manual.md",
                "https://github.com/rxb06/credactor",
                "v2.7.5",
                TOOL_DIR,
            )

    def test_raw_html_escaped(self) -> None:
        doc = build.render_markdown_doc(
            "# Heading\n\n<script>alert(1)</script>\n",
            "docs/setup.md",
            repo_url="https://github.com/rxb06/credactor",
            tag="v2.7.5",
            tool_dir=TOOL_DIR,
        )
        self.assertNotIn("<script>", doc.html)
        self.assertIn("&lt;script&gt;", doc.html)


class CodeAndShortcodeTests(unittest.TestCase):
    def test_code_block_comments_severity_and_redacted(self) -> None:
        sample = (
            "```bash\n"
            "# full line comment\n"
            "credactor --ci .  # trailing comment\n"
            'val = "xK9#[REDACTED]"\n'
            "```\n\n"
            "```text\n"
            "Line 1  [CRITICAL]  AWS key\n"
            "Line 2  [HIGH]  Generic token\n"
            "Line 3  [MEDIUM]  Heuristic\n"
            "Line 4  [LOW]  Note\n"
            "```\n"
        )
        doc = build.render_markdown_doc(
            sample,
            "docs/examples.md",
            repo_url="https://github.com/rxb06/credactor",
            tag="v2.7.5",
            tool_dir=TOOL_DIR,
        )
        self.assertIn('<pre tabindex="0"><code class="language-bash">', doc.html)
        self.assertIn('<span class="code-comment"># full line comment</span>', doc.html)
        self.assertIn('<span class="code-comment"># trailing comment</span>', doc.html)
        self.assertIn('<span class="redacted-mark">[REDACTED]</span>', doc.html)
        self.assertNotIn('<span class="code-comment">#[REDACTED]', doc.html)
        self.assertIn('<span class="sev-critical">[CRITICAL]</span>', doc.html)
        self.assertIn('<span class="sev-high">[HIGH]</span>', doc.html)
        self.assertIn('<span class="sev-medium">[MEDIUM]</span>', doc.html)
        self.assertIn('<span class="sev-low">[LOW]</span>', doc.html)

    def test_shortcodes_replaced_and_unknown_rejected(self) -> None:
        ok_md = (
            "# Security\n\n"
            "| Version | Supported |\n"
            "|---|---|\n"
            "| 2.7.x | :white_check_mark: |\n"
            "| 2.6.x | :x: |\n\n"
            "Use `external:gitleaks:AWS`.\n"
        )
        doc = build.render_markdown_doc(
            ok_md,
            "SECURITY.md",
            repo_url="https://github.com/rxb06/credactor",
            tag="v2.7.5",
            tool_dir=TOOL_DIR,
        )
        self.assertIn("<td>Yes</td>", doc.html)
        self.assertIn("<td>No</td>", doc.html)
        self.assertIn("<code>external:gitleaks:AWS</code>", doc.html)
        self.assertNotIn(":white_check_mark:", doc.html)

        bad_md = "# Security\n\nSupported :rocket: soon.\n"
        with self.assertRaises(build.BuildError):
            build.render_markdown_doc(
                bad_md,
                "SECURITY.md",
                repo_url="https://github.com/rxb06/credactor",
                tag="v2.7.5",
                tool_dir=TOOL_DIR,
            )


if __name__ == "__main__":
    unittest.main()
