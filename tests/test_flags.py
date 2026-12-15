"""Unit tests for flag index generation and manual cross-check."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import build

REPO_ROOT = Path(__file__).resolve().parent.parent


class FlagIndexTests(unittest.TestCase):
    def test_real_tool_parser_matches_manual(self) -> None:
        cfg = build.load_config(REPO_ROOT)
        docs = build.render_all_tool_docs(REPO_ROOT, cfg)
        flags, options = build.extract_parser_flags(
            REPO_ROOT / "tool", docs["/docs/manual/"].heading_ids
        )
        self.assertGreaterEqual(len(flags), 22)
        self.assertIn("--fix-all", options)
        self.assertIn("-f", options)
        self.assertIn("--format", options)

        rendered = build.render_flags_index_html(flags)
        for flag in flags:
            self.assertIn(f'id="{flag.anchor}"', rendered)
            self.assertIn(f'href="#{flag.anchor}"', rendered)
        # Ensure anchor uses --format -> #format rather than -f
        self.assertIn('id="format"', rendered)
        self.assertIn('id="fix-all"', rendered)

    def test_missing_flag_in_manual_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tool"
            (tdir / "credactor").mkdir(parents=True)
            (tdir / "docs").mkdir(parents=True)
            shutil.copy2(REPO_ROOT / "tool" / "credactor" / "__init__.py", tdir / "credactor" / "__init__.py")
            shutil.copy2(REPO_ROOT / "tool" / "credactor" / "cli.py", tdir / "credactor" / "cli.py")
            # Copy remaining package files needed by cli.py imports
            for pyf in (REPO_ROOT / "tool" / "credactor").glob("*.py"):
                shutil.copy2(pyf, tdir / "credactor" / pyf.name)
            manual_text = (REPO_ROOT / "tool" / "docs" / "manual.md").read_text(encoding="utf-8")
            # Drop --scan-json row from Flag quick reference table
            broken = "\n".join(
                line for line in manual_text.splitlines() if "`--scan-json`" not in line
            )
            (tdir / "docs" / "manual.md").write_text(broken, encoding="utf-8")
            with self.assertRaises(build.BuildError):
                build.extract_parser_flags(tdir)

    def test_extra_flag_in_manual_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tool"
            (tdir / "credactor").mkdir(parents=True)
            (tdir / "docs").mkdir(parents=True)
            for pyf in (REPO_ROOT / "tool" / "credactor").glob("*.py"):
                shutil.copy2(pyf, tdir / "credactor" / pyf.name)
            manual_text = (REPO_ROOT / "tool" / "docs" / "manual.md").read_text(encoding="utf-8")
            manual_text = manual_text.replace(
                "| `--scan-json` | config |",
                "| `--phantom-flag` | config | Invented |\n| `--scan-json` | config |",
            )
            (tdir / "docs" / "manual.md").write_text(manual_text, encoding="utf-8")
            with self.assertRaises(build.BuildError):
                build.extract_parser_flags(tdir)


if __name__ == "__main__":
    unittest.main()
