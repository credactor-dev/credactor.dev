"""Tests verifying playground sample templates and generated values against native Credactor."""

from __future__ import annotations

import contextlib
import io
import json
import math
import random
import string
import tempfile
import unittest
from pathlib import Path

from build import load_tool_parser  # noqa: F401 - ensures repo root import check works

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "samples"
TOOL_DIR = ROOT / "tool"

SAFE_SUBSTRINGS = (
    "test_",
    "mock_",
    "fake_",
    "example",
    "changeme",
    "placeholder",
    "your_",
    "redacted",
    "xxx",
    "dummy",
    "sample",
    "secret",
    "password",
)

ALNUM_CHARS = string.digits + string.ascii_uppercase + string.ascii_lowercase
UPPER_ALNUM = string.digits + string.ascii_uppercase
HEX_CHARS = "0123456789abcdef"

EXPECTED_FINDINGS = {
    ("config.py", 4, "pattern:GitHub token", "critical"),
    ("config.py", 5, "pattern:AWS access key", "critical"),
    ("config.py", 6, "variable:db_password", "high"),
    ("settings.yaml", 4, "pattern:connection string", "high"),
    (".env.production", 2, "pattern:AWS access key", "critical"),
    (".env.production", 3, "variable:POSTGRES_PASSWORD", "high"),
}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def has_safe_substring(value: str) -> bool:
    lowered = value.lower()
    return any(sub in lowered for sub in SAFE_SUBSTRINGS)


def pick_chars(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def gen_high_entropy(rng: random.Random, length: int = 18, min_entropy: float = 3.8) -> str:
    while True:
        candidate = pick_chars(rng, ALNUM_CHARS, length)
        if not has_safe_substring(candidate) and shannon_entropy(candidate) >= min_entropy:
            return candidate


def gen_github(rng: random.Random) -> str:
    while True:
        val = "ghp_" + pick_chars(rng, ALNUM_CHARS, 36)
        if not has_safe_substring(val):
            return val


def gen_aws(rng: random.Random) -> str:
    while True:
        val = "AKIA" + pick_chars(rng, UPPER_ALNUM, 16)
        if not has_safe_substring(val):
            return val


def instantiate_samples(seed: int) -> dict[str, str]:
    rng = random.Random(seed)
    replacements = {
        "%%GH%%": gen_github(rng),
        "%%AW1%%": gen_aws(rng),
        "%%PW1%%": gen_high_entropy(rng, 18, 3.8),
        "%%DB%%": f"postgresql://app_user:{gen_high_entropy(rng, 16, 3.5)}@db.internal.example:5432/app",
        "%%SH%%": pick_chars(rng, HEX_CHARS, 40),
        "%%IG%%": gen_github(rng),
        "%%AW2%%": gen_aws(rng),
        "%%PW2%%": gen_high_entropy(rng, 18, 3.8),
        "%%SU%%": gen_github(rng),
    }
    out: dict[str, str] = {}
    for path in sorted(SAMPLES_DIR.iterdir()):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for key, val in replacements.items():
            text = text.replace(key, val)
        out[path.name] = text
    return out


def _run_credactor_cli(argv: list[str]) -> tuple[int, str, str]:
    import importlib
    import sys

    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    tool_str = str(TOOL_DIR.resolve())
    saved = {k: sys.modules.pop(k) for k in list(sys.modules) if k == "credactor" or k.startswith("credactor.")}
    sys.path.insert(0, tool_str)
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    try:
        cli_mod = importlib.import_module("credactor.cli")
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                cli_mod.main(argv)
                code = 0
            except SystemExit as exc:
                code = 0 if exc.code is None else int(exc.code)
        return code, stdout_buf.getvalue(), stderr_buf.getvalue()
    finally:
        if sys.path and sys.path[0] == tool_str:
            sys.path.pop(0)
        for k in list(sys.modules):
            if k == "credactor" or k.startswith("credactor."):
                sys.modules.pop(k, None)
        sys.modules.update(saved)
        sys.dont_write_bytecode = prev_dont_write


class PlaygroundSamplesTests(unittest.TestCase):
    def test_expected_findings_match_across_twenty_seeds(self) -> None:
        for seed in range(100, 120):
            files = instantiate_samples(seed)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for name, content in files.items():
                    (root / name).write_text(content, encoding="utf-8")

                code, out, _ = _run_credactor_cli(["--dry-run", "--format", "json", str(root)])
                self.assertEqual(code, 1, f"Seed {seed} unexpected exit code {code}")
                report = json.loads(out)
                actual = {
                    (Path(item["file"]).name, int(item["line"]), item["type"], item["severity"])
                    for item in report["findings"]
                }
                self.assertEqual(actual, EXPECTED_FINDINGS, f"Seed {seed} mismatch: {actual}")

    def test_text_and_sarif_dry_run_formats(self) -> None:
        files = instantiate_samples(42)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in files.items():
                (root / name).write_text(content, encoding="utf-8")

            code, out, _ = _run_credactor_cli(["--dry-run", "--no-color", str(root)])
            self.assertEqual(code, 1)
            self.assertIn("6 finding(s) in 3 file(s)", out)
            self.assertIn("[REDACTED]", out)
            self.assertNotIn("README.txt", out)
            self.assertNotIn("changeme", out)

            s_code, s_out, _ = _run_credactor_cli(["--dry-run", "--format", "sarif", str(root)])
            self.assertEqual(s_code, 1)
            sarif = json.loads(s_out)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 6)

    def test_fix_all_modes_and_custom_secret_rejection(self) -> None:
        for mode, extra, expected_substrings in (
            ("sentinel", [], {'REDACTED_BY_CREDACTOR'}),
            ("env", [], {'os.environ["GITHUB_TOKEN"]', 'os.environ["AWS_ACCESS_KEY"]', 'os.environ["DB_PASSWORD"]', "${POSTGRES_PASSWORD}"}),
            ("custom", ["--replacement", "REDACTED_DEV"], {"REDACTED_DEV"}),
        ):
            files = instantiate_samples(77)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for name, content in files.items():
                    (root / name).write_text(content, encoding="utf-8")

                code, _, _ = _run_credactor_cli(
                    ["--fix-all", "--yes", "--no-color", "--replace-with", mode, *extra, str(root)]
                )
                self.assertEqual(code, 0, f"fix-all mode={mode} failed")

                cfg_after = (root / "config.py").read_text(encoding="utf-8")
                env_after = (root / ".env.production").read_text(encoding="utf-8")
                joined = cfg_after + "\n" + env_after
                for expected in expected_substrings:
                    self.assertIn(expected, joined)

                # Negatives remain untouched
                self.assertIn('commit = "', cfg_after)
                self.assertIn('password = os.environ["DB_PASSWORD"]', cfg_after)
                self.assertIn('staging_password = "changeme"', cfg_after)
                self.assertIn("# credactor:ignore", cfg_after)
                self.assertIn('fixture_token = "ghp_', (root / "README.txt").read_text(encoding="utf-8"))

                # Backup files created for modified files only
                baks = sorted(p.name for p in root.glob("*.bak"))
                self.assertEqual(len(baks), 3)

                # Subsequent dry-run finds nothing in rewritten config.py / settings.yaml / .env.production
                # (remove .bak files before re-scanning because .env.*.bak still matches .env.*)
                for bak in root.glob("*.bak"):
                    bak.unlink()
                rescan_code, _, _ = _run_credactor_cli(["--dry-run", "--no-color", str(root)])
                self.assertEqual(rescan_code, 0)

        # Custom replacement outside the allowed charset exits 2
        files = instantiate_samples(77)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in files.items():
                (root / name).write_text(content, encoding="utf-8")
            bad_code, _, bad_err = _run_credactor_cli(
                [
                    "--fix-all",
                    "--yes",
                    "--replace-with",
                    "custom",
                    "--replacement",
                    "bad value!",
                    str(root),
                ]
            )
            self.assertEqual(bad_code, 2, f"Expected exit 2, stderr={bad_err!r}")
            self.assertIn("allowed set", bad_err)


if __name__ == "__main__":
    unittest.main()
