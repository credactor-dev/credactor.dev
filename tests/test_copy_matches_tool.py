"""Check the hand-written tool output on the site against the pinned tool."""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import select
import subprocess
import sys
import tempfile
import time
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


def run_tool(cwd: Path, *args: str, answers: tuple[str, ...] = ()) -> str:
    """Run the pinned tool in a terminal, answer its prompts, and return the screen."""
    import pty

    env = {**os.environ, "PYTHONPATH": str(TOOL_DIR), "NO_COLOR": "1"}
    master, slave = pty.openpty()
    cmd = [sys.executable, "-B", "-P", "-m", "credactor", *args]
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)
    screen = b""
    waiting = list(answers)
    deadline = time.monotonic() + 30
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                screen += chunk
                if waiting and screen.endswith(b"[y/N]: "):
                    os.write(master, waiting.pop(0).encode() + b"\n")
            elif proc.poll() is not None:
                break
    finally:
        if proc.poll() is None and time.monotonic() >= deadline:
            proc.kill()
        proc.wait()
        os.close(master)
    return screen.decode("utf-8").replace("\r\n", "\n")


def git(cwd: Path, *args: str) -> None:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "a"
        env[f"GIT_{role}_EMAIL"] = "a@example.invalid"
        env[f"GIT_{role}_DATE"] = "2026-01-01T00:00:00Z"
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)


@unittest.skipIf(sys.platform == "win32", "needs a POSIX terminal")
class CommandLineExampleTests(unittest.TestCase):
    """Run each command-line example on /try/ and compare it with the page."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "project"
        self.dir.mkdir()

    def assert_shown(self, title: str, screen: str, afterwards: str | None = None) -> None:
        page = (ROOT / "templates" / "try.html").read_text(encoding="utf-8")
        blocks = re.findall(rf'aria-label="{title}: [^"]+">\s*<pre><samp>(.*?)</samp>', page, re.S)
        shown = [html.unescape(re.sub(r"<[^>]+>", "", b)) for b in blocks]
        self.assertEqual(len(shown), 1 if afterwards is None else 2, title)
        at = 0
        for part in shown[0].split("\n...\n"):
            found = screen.find(part, at)
            self.assertGreaterEqual(found, 0, f"{title}: not in the tool's output:\n{part}\n---\n{screen}")
            at = found + len(part)
        if afterwards is not None:
            self.assertEqual(shown[1].strip(), afterwards.strip())

    def test_interactive(self) -> None:
        (self.dir / "config.py").write_text(SAMPLE, encoding="utf-8")
        self.assert_shown("Decide on each finding", run_tool(self.dir, ".", answers=("y", "n")))

    def test_mask(self) -> None:
        config = self.dir / "config.py"
        config.write_text(SAMPLE, encoding="utf-8")
        screen = run_tool(self.dir, "--fix-all", "--replace-with", "mask", ".", answers=("y", "y"))
        self.assert_shown("Keep part of each secret", screen, config.read_text(encoding="utf-8"))

    def test_staged(self) -> None:
        config = self.dir / "config.py"
        git(self.dir, "init", "-q")
        config.write_text("import os\n" + SAMPLE.splitlines()[0] + "\n", encoding="utf-8")
        git(self.dir, "add", "config.py")
        config.write_text("import os\n", encoding="utf-8")
        self.assert_shown("Check what you are about to commit", run_tool(self.dir, "--staged"))

    def test_history(self) -> None:
        config = self.dir / "config.py"
        git(self.dir, "init", "-q")
        config.write_text(SAMPLE.splitlines()[0] + "\n", encoding="utf-8")
        git(self.dir, "add", "config.py")
        git(self.dir, "commit", "-qm", "a")
        config.write_text("import os\n", encoding="utf-8")
        git(self.dir, "commit", "-qam", "b")
        self.assertIn("[OK]", run_tool(self.dir, "--dry-run", "."))
        self.assert_shown("Find a secret that was deleted later", run_tool(self.dir, "--scan-history", "."))

    def test_gitleaks_report(self) -> None:
        # Gitleaks is not needed here: the report has the fields it writes.
        token = "patG" + secrets.token_hex(7)[:13] + "." + secrets.token_hex(32)
        source = self.dir / "sync.py"
        source.write_text(f'AIRTABLE = "{token}"\n', encoding="utf-8")
        self.assertIn("[OK]", run_tool(self.dir, "--dry-run", "."))
        finding = {
            "RuleID": "airtable-personnal-access-token",
            "File": "sync.py",
            "StartLine": 1,
            "Match": token,
            "Secret": token,
        }
        (self.dir.parent / "gitleaks.json").write_text(json.dumps([finding]), encoding="utf-8")
        screen = run_tool(self.dir, "--from-gitleaks", "../gitleaks.json", "--fix-all", ".", answers=("y",))
        self.assert_shown("Use a report from another scanner", screen, source.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
