"""Unit tests for version, tag, commit SHA, changelog, and wheel checks."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

import build


def _mutate_one_char(value: str) -> str:
    """Return value with its last character changed by one code point."""
    last = value[-1]
    replacement = "0" if last != "0" else "1"
    return value[:-1] + replacement


class VersionCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

        self.tool_dir = self.root / "tool"
        (self.tool_dir / "credactor").mkdir(parents=True)
        (self.tool_dir / "credactor" / "__init__.py").write_text(
            '__version__ = "2.7.5"\n', encoding="utf-8"
        )
        (self.tool_dir / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [2.7.5] - 2026-10-22\n\n- Release.\n",
            encoding="utf-8",
        )

        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        subprocess.run(["git", "init", "-q"], cwd=self.tool_dir, check=True, env=git_env)
        subprocess.run(["git", "add", "."], cwd=self.tool_dir, check=True, env=git_env)
        subprocess.run(
            ["git", "commit", "-q", "-m", "v2.7.5"],
            cwd=self.tool_dir,
            check=True,
            env=git_env,
        )
        self.head_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=self.tool_dir,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

        self.vendor_dir = self.root / "vendor"
        self.vendor_dir.mkdir()
        self._write_wheel("2.7.5", "2.7.5")
        self._write_site_toml(version="2.7.5", tag="v2.7.5", sha=self.head_sha, date="2026-10-22")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_site_toml(self, *, version: str, tag: str, sha: str, date: str) -> None:
        (self.root / "site.toml").write_text(
            f'[site]\nname = "credactor"\nurl = "https://credactor.dev"\n\n'
            f'[tool]\nversion = "{version}"\ntag = "{tag}"\nsha = "{sha}"\n'
            f'release_date = "{date}"\nrepo_url = "https://github.com/rxb06/credactor"\n',
            encoding="utf-8",
        )

    def _write_wheel(self, file_version: str, metadata_version: str) -> Path:
        for existing in self.vendor_dir.glob("credactor-*.whl"):
            existing.unlink()
        whl = self.vendor_dir / f"credactor-{file_version}-py3-none-any.whl"
        with zipfile.ZipFile(whl, "w") as zf:
            zf.writestr(
                f"credactor-{file_version}.dist-info/METADATA",
                f"Metadata-Version: 2.1\nName: credactor\nVersion: {metadata_version}\n",
            )
        return whl

    def test_valid_fixture_passes(self) -> None:
        cfg = build.load_config(self.root)
        info = build.verify_versions_and_shas(self.root, cfg)
        self.assertEqual(info["version"], "2.7.5")
        self.assertEqual(info["sha"], self.head_sha)
        self.assertEqual(info["release_date"], "2026-10-22")

    def test_mutated_sha_in_site_toml_fails(self) -> None:
        bad_sha = _mutate_one_char(self.head_sha)
        self._write_site_toml(version="2.7.5", tag="v2.7.5", sha=bad_sha, date="2026-10-22")
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))

    def test_mutated_version_in_site_toml_fails(self) -> None:
        self._write_site_toml(version="2.7.6", tag="v2.7.6", sha=self.head_sha, date="2026-10-22")
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))

    def test_mutated_tag_fails(self) -> None:
        self._write_site_toml(version="2.7.5", tag="v2.7.4", sha=self.head_sha, date="2026-10-22")
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))

    def test_mutated_init_version_fails(self) -> None:
        (self.tool_dir / "credactor" / "__init__.py").write_text(
            '__version__ = "2.7.4"\n', encoding="utf-8"
        )
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))

    def test_mutated_changelog_version_fails(self) -> None:
        (self.tool_dir / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [2.7.4] - 2026-10-22\n", encoding="utf-8"
        )
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))

    def test_mutated_changelog_date_fails(self) -> None:
        (self.tool_dir / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [2.7.5] - 2026-10-23\n", encoding="utf-8"
        )
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))

    def test_mutated_wheel_filename_fails(self) -> None:
        self._write_wheel("2.7.4", "2.7.5")
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))

    def test_mutated_wheel_metadata_fails(self) -> None:
        self._write_wheel("2.7.5", "2.7.4")
        with self.assertRaises(build.BuildError):
            build.verify_versions_and_shas(self.root, build.load_config(self.root))


if __name__ == "__main__":
    unittest.main()
