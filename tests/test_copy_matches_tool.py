"""Check the hand-written tool output on the site against the pinned tool."""

from __future__ import annotations

import html
import re
import tempfile
import unittest
from pathlib import Path

from tests.test_playground_samples import _run_credactor_cli

ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = ROOT / "tool"
SAMPLE = 'db_password = "h8Tq2vKp9mRz4Wd"\naws_key = "AKIAIOSFODNN7EXAMPLE"\n'


def samp_blocks(name: str) -> list[str]:
    text = (ROOT / "templates" / name).read_text(encoding="utf-8")
    blocks = re.findall(r"<samp>(.*?)</samp>", text, re.S)
    return [html.unescape(re.sub(r"<[^>]+>", "", b)) for b in blocks]


class CopyMatchesToolTests(unittest.TestCase):
    def test_sample_report_is_what_the_tool_prints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "config.py").write_text(SAMPLE, encoding="utf-8")
            code, out, _ = _run_credactor_cli(["--dry-run", "--no-color", tmp])
        self.assertEqual(code, 1)
        for name in ("home.html", "try.html"):
            (shown,) = [b for b in samp_blocks(name) if "CREDENTIAL SCAN REPORT" in b]
            self.assertIn(shown.strip(), out, name)

    def test_trust_page_grep_output_matches_the_source(self) -> None:
        (shown,) = [b for b in samp_blocks("trust.html") if "import subprocess" in b]
        checked = 0
        for line in shown.splitlines():
            if line == "...":
                continue
            rel, number, text = line.split(":", 2)
            source = (TOOL_DIR / rel).read_text(encoding="utf-8").splitlines()
            self.assertEqual(source[int(number) - 1], text, line)
            checked += 1
        self.assertGreaterEqual(checked, 4)

    def test_trust_page_names_every_module_that_the_grep_matches(self) -> None:
        pattern = re.compile(
            r"socket|urllib\.request|http\.client|\bssl\b|ftplib|smtplib|xmlrpc|webbrowser|subprocess"
        )
        matched = {
            p.name for p in (TOOL_DIR / "credactor").glob("*.py") if pattern.search(p.read_text(encoding="utf-8"))
        }
        self.assertEqual(matched, {"walker.py", "scanner.py", "patterns.py"})


if __name__ == "__main__":
    unittest.main()
