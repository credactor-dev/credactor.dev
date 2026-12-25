"""Check the hand-written tool output on the site against the pinned tool."""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import select
import shlex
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


def run_in_terminal(cwd: Path, command: str, env: dict[str, str], answers: list[str]) -> str:
    """Run a shell command in a terminal, answer its prompts, and return the screen."""
    import pty

    master, slave = pty.openpty()
    proc = subprocess.Popen(["sh", "-c", command], cwd=cwd, env=env, stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)
    screen = b""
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
                if answers and screen.endswith(b"[y/N]: "):
                    os.write(master, answers.pop(0).encode() + b"\n")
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


def example_steps(title: str) -> list[tuple[str, str]]:
    """Return each command of an example on /try/ with the output shown under it."""
    page = (ROOT / "templates" / "try.html").read_text(encoding="utf-8")
    (block,) = re.findall(rf'aria-label="Example: {re.escape(title)}">\s*<pre>(.*?)</pre>', page, re.S)
    if re.sub(r"<(code|samp)>.*?</\1>", "", block, flags=re.S).strip():
        raise AssertionError(f"{title}: text outside <code> and <samp>")
    steps: list[tuple[str, str]] = []
    for tag, body in re.findall(r"<(code|samp)>(.*?)</\1>", block, re.S):
        text = html.unescape(re.sub(r"<[^>]+>", "", body)).replace("$$", "$")
        if tag == "code":
            steps.append((text.removeprefix("$ "), ""))
        else:
            steps[-1] = (steps[-1][0], text)
    return steps


def shown_output_pattern(shown: str) -> str:
    """Match the whole output. A line of three dots stands for one or more other lines."""
    return "".join(r"(?:.*\n)+?" if line == "..." else re.escape(line) + r"\n" for line in shown.splitlines())


@unittest.skipIf(sys.platform == "win32", "needs a POSIX terminal")
class CommandLineExampleTests(unittest.TestCase):
    """Run the commands of each example on /try/ as shown and compare all of their output."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "project"
        self.bin = Path(tmp.name) / "bin"
        self.dir.mkdir()
        self.bin.mkdir()
        self.config = self.dir / "config.py"
        self.add_command("credactor", f'exec {shlex.quote(sys.executable)} -B -P -m credactor "$@"')

    def add_command(self, name: str, script: str) -> None:
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{script}\n", encoding="utf-8")
        path.chmod(0o755)

    def check_example(self, title: str, *answers: str) -> None:
        env = {
            **os.environ,
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "PYTHONPATH": str(TOOL_DIR),
            "NO_COLOR": "1",
            "TERM": "dumb",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        waiting = list(answers)
        for command, shown in example_steps(title):
            screen = run_in_terminal(self.dir, command, env, waiting)
            self.assertRegex(screen, rf"\A\n*{shown_output_pattern(shown)}\n*\Z", f"{title}: {command}")
        self.assertEqual(waiting, [], f"{title}: prompts that were never asked")

    def test_every_example_is_checked(self) -> None:
        page = (ROOT / "templates" / "try.html").read_text(encoding="utf-8")
        source = Path(__file__).read_text(encoding="utf-8")
        section = page[page.index('id="limits-heading"') :]
        titles = re.findall(r"<h3><a [^>]+>([^<]+)</a></h3>", section)
        self.assertTrue(titles)
        self.assertEqual(titles, re.findall(r'aria-label="Example: ([^"]+)"', section))
        for title in titles:
            self.assertIn(f'self.check_example("{title}"', source)

    def test_other_scanners(self) -> None:
        # The scanners are not needed here: stand-ins take the arguments shown on the page,
        # and write reports with the fields that Credactor reads.
        netlify = "nfp_" + secrets.token_hex(18)
        figma = "figd_" + secrets.token_hex(20)
        (self.dir / "sync.py").write_text(f'netlify = "{netlify}"\nfigma = "{figma}"\n', encoding="utf-8")
        gitleaks = [
            {
                "RuleID": "netlify-access-token",
                "File": "sync.py",
                "StartLine": 1,
                "Match": f'netlify = "{netlify}"',
                "Secret": netlify,
            }
        ]
        trufflehog = [
            {
                "DetectorName": name,
                "Raw": raw,
                "Verified": False,
                "SourceMetadata": {"Data": {"Filesystem": {"file": "sync.py", "line": line}}},
            }
            for name, raw, line in (
                ("FigmaPersonalAccessToken", figma, 2),
                ("Netlify", netlify, 1),
            )
        ]
        (self.bin / "gitleaks.out").write_text(json.dumps(gitleaks), encoding="utf-8")
        (self.bin / "trufflehog.out").write_text("".join(json.dumps(f) + "\n" for f in trufflehog), encoding="utf-8")
        self.add_command(
            "gitleaks", '[ "$*" = "dir . -f json -r ../gl.json" ] && cat "$0.out" > ../gl.json && echo "leaks found: 1"'
        )
        self.add_command(
            "trufflehog",
            '[ "$*" = "filesystem . --no-verification --json" ] && cat "$0.out" && echo "finished scanning" >&2',
        )
        code, out, _ = _run_credactor_cli(["--dry-run", "--no-color", str(self.dir)])
        self.assertEqual(code, 0, out)
        self.check_example("Fix what other scanners found", "y")

    def test_mask(self) -> None:
        self.config.write_text(SAMPLE, encoding="utf-8")
        self.check_example("Mask instead of remove", "y", "y")

    def test_history(self) -> None:
        git(self.dir, "init", "-q")
        self.config.write_text(SAMPLE.splitlines()[0] + "\n", encoding="utf-8")
        git(self.dir, "add", "config.py")
        git(self.dir, "commit", "-qm", "a")
        self.config.write_text("import os\n", encoding="utf-8")
        git(self.dir, "commit", "-qam", "b")
        self.check_example("Find deleted secrets in git history")

    def test_staged(self) -> None:
        git(self.dir, "init", "-q")
        self.config.write_text(SAMPLE.splitlines()[0] + "\n", encoding="utf-8")
        self.check_example("Stop a commit")

    def test_interactive(self) -> None:
        self.config.write_text(SAMPLE, encoding="utf-8")
        self.check_example("Decide one by one", "y", "n")


if __name__ == "__main__":
    unittest.main()
