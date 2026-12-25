#!/usr/bin/env python3
"""Download, hash-verify, prune, and check vendored assets for credactor.dev."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from pathlib import Path

PYODIDE_KEEP_FILES = (
    "pyodide-lock.json",
    "pyodide.asm.mjs",
    "pyodide.asm.wasm",
    "pyodide.js",
    "python_stdlib.zip",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_bytes(url: str, *, accept: str | None = None) -> bytes:
    headers = {"User-Agent": "credactor-dev-vendor/1.0"}
    if accept:
        headers["Accept"] = accept
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def download_to_file(url: str, dest: Path) -> str:
    digest = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": "credactor-dev-vendor/1.0"})
    with urllib.request.urlopen(req, timeout=300) as resp, dest.open("wb") as fh:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            fh.write(chunk)
            digest.update(chunk)
    return digest.hexdigest()


def load_config(root: Path) -> dict:
    with (root / "site.toml").open("rb") as fh:
        return tomllib.load(fh)


def fetch_pypi_wheel_info(pypi_json_url: str, version: str) -> tuple[str, str, str]:
    raw = fetch_bytes(pypi_json_url, accept="application/json")
    data = json.loads(raw.decode("utf-8"))
    pkg_version = data.get("info", {}).get("version")
    if pkg_version != version:
        raise RuntimeError(f"PyPI info.version mismatch: expected {version}, got {pkg_version}")
    expected_filename = f"credactor-{version}-py3-none-any.whl"
    for entry in data.get("urls", []):
        if entry.get("filename") == expected_filename and entry.get("packagetype") == "bdist_wheel":
            sha = entry.get("digests", {}).get("sha256", "")
            url = entry.get("url", "")
            if not sha or not url:
                raise RuntimeError(f"PyPI entry missing url or sha256 for {expected_filename}")
            return expected_filename, url, sha
    raise RuntimeError(f"Wheel {expected_filename} not found in {pypi_json_url}")


def fetch_pyodide_release_info(pyodide_version: str) -> tuple[str, str]:
    api_url = f"https://api.github.com/repos/pyodide/pyodide/releases/tags/{pyodide_version}"
    raw = fetch_bytes(api_url, accept="application/vnd.github+json")
    data = json.loads(raw.decode("utf-8"))
    asset_name = f"pyodide-core-{pyodide_version}.tar.bz2"
    for asset in data.get("assets", []):
        if asset.get("name") == asset_name:
            url = asset.get("browser_download_url", "")
            digest = asset.get("digest", "")
            if digest.startswith("sha256:"):
                digest = digest[len("sha256:") :]
            if not url or len(digest) != 64:
                raise RuntimeError(f"Missing download URL or sha256 digest for {asset_name}")
            return url, digest
    raise RuntimeError(f"Asset {asset_name} not found in Pyodide release {pyodide_version}")


def refresh_vendor(root: Path) -> None:
    config = load_config(root)
    version = config["tool"]["version"]
    pypi_json_url = config["tool"]["pypi_json_url"]
    pyodide_version = config["playground"]["pyodide_version"]

    vendor_dir = root / "vendor"
    vendor_dir.mkdir(parents=True, exist_ok=True)
    pyodide_dest_root = vendor_dir / "pyodide"
    pyodide_dest = pyodide_dest_root / pyodide_version

    wheel_name, wheel_url, wheel_sha = fetch_pypi_wheel_info(pypi_json_url, version)
    pyodide_url, pyodide_archive_sha = fetch_pyodide_release_info(pyodide_version)

    files_manifest: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp = Path(tmp_dir)

        wheel_tmp = tmp / wheel_name
        got_wheel_sha = download_to_file(wheel_url, wheel_tmp)
        if got_wheel_sha != wheel_sha:
            raise RuntimeError(
                f"Downloaded wheel sha256 mismatch: expected {wheel_sha}, got {got_wheel_sha}"
            )

        for old_whl in vendor_dir.glob("credactor-*.whl"):
            old_whl.unlink()
        wheel_final = vendor_dir / wheel_name
        shutil.move(str(wheel_tmp), str(wheel_final))
        files_manifest.append(
            {
                "path": wheel_name,
                "sha256": wheel_sha,
                "size": wheel_final.stat().st_size,
                "source_url": wheel_url,
                "project": f"credactor {version}",
                "license": "Apache-2.0",
            }
        )

        archive_tmp = tmp / f"pyodide-core-{pyodide_version}.tar.bz2"
        got_archive_sha = download_to_file(pyodide_url, archive_tmp)
        if got_archive_sha != pyodide_archive_sha:
            raise RuntimeError(
                f"Pyodide archive sha256 mismatch: expected {pyodide_archive_sha}, got {got_archive_sha}"
            )

        if pyodide_dest_root.exists():
            shutil.rmtree(pyodide_dest_root)
        pyodide_dest.mkdir(parents=True, exist_ok=True)

        want = set(PYODIDE_KEEP_FILES)
        extracted: set[str] = set()
        with tarfile.open(archive_tmp, "r:bz2") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                base = Path(member.name).name
                if base in want and member.name.count("/") <= 1:
                    src = tf.extractfile(member)
                    if src is None:
                        continue
                    data = src.read()
                    out_file = pyodide_dest / base
                    out_file.write_bytes(data)
                    extracted.add(base)

        missing = sorted(want - extracted)
        if missing:
            raise RuntimeError(f"Pyodide archive missing required files: {missing}")

        lock_data = json.loads((pyodide_dest / "pyodide-lock.json").read_text(encoding="utf-8"))
        cpython_version = lock_data.get("info", {}).get("python")
        if not cpython_version:
            raise RuntimeError("Could not read info.python from pyodide-lock.json")

        cpython_license_url = f"https://raw.githubusercontent.com/python/cpython/v{cpython_version}/LICENSE"
        cpython_license_bytes = fetch_bytes(cpython_license_url)
        cpython_text = cpython_license_bytes.decode("utf-8", errors="strict")
        if "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2" not in cpython_text:
            raise RuntimeError(f"Unexpected CPython LICENSE content from {cpython_license_url}")
        cpython_license_path = pyodide_dest / "CPYTHON-LICENSE"
        cpython_license_path.write_bytes(cpython_license_bytes)
        cpython_license_sha = sha256_bytes(cpython_license_bytes)

        for name in sorted(PYODIDE_KEEP_FILES):
            fpath = pyodide_dest / name
            # These two hold CPython's interpreter and standard library as well.
            has_cpython = name in ("pyodide.asm.wasm", "python_stdlib.zip")
            rel = f"pyodide/{pyodide_version}/{name}"
            files_manifest.append(
                {
                    "path": rel,
                    "sha256": sha256_file(fpath),
                    "size": fpath.stat().st_size,
                    "source_url": pyodide_url,
                    "project": f"Pyodide {pyodide_version}",
                    "license": "MPL-2.0 AND PSF-2.0" if has_cpython else "MPL-2.0",
                }
            )

        pyodide_license_url = f"https://raw.githubusercontent.com/pyodide/pyodide/{pyodide_version}/LICENSE"
        pyodide_license_bytes = fetch_bytes(pyodide_license_url)
        if "Mozilla Public License Version 2.0" not in pyodide_license_bytes.decode("utf-8", errors="strict"):
            raise RuntimeError(f"Unexpected Pyodide LICENSE content from {pyodide_license_url}")
        pyodide_license_path = pyodide_dest / "LICENSE"
        pyodide_license_path.write_bytes(pyodide_license_bytes)
        files_manifest.append(
            {
                "path": f"pyodide/{pyodide_version}/LICENSE",
                "sha256": sha256_bytes(pyodide_license_bytes),
                "size": pyodide_license_path.stat().st_size,
                "source_url": pyodide_license_url,
                "project": f"Pyodide {pyodide_version}",
                "license": "MPL-2.0",
            }
        )

        files_manifest.append(
            {
                "path": f"pyodide/{pyodide_version}/CPYTHON-LICENSE",
                "sha256": cpython_license_sha,
                "size": cpython_license_path.stat().st_size,
                "source_url": cpython_license_url,
                "project": f"CPython {cpython_version} (inside Pyodide)",
                "license": "PSF-2.0",
            }
        )

    files_manifest.sort(key=lambda item: str(item["path"]))
    lock_doc = {
        "schema_version": 1,
        "credactor_wheel": {
            "filename": wheel_name,
            "sha256": wheel_sha,
            "pypi_json_url": pypi_json_url,
            "download_url": wheel_url,
        },
        "pyodide": {
            "version": pyodide_version,
            "cpython_version": cpython_version,
            "archive_url": pyodide_url,
            "archive_sha256": pyodide_archive_sha,
        },
        "files": files_manifest,
    }
    lock_path = vendor_dir / "VENDOR.lock"
    lock_path.write_text(json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8")
    print(f"Vendored {len(files_manifest)} files into {vendor_dir} and updated VENDOR.lock")


def verify_vendor_offline(root: Path) -> list[str]:
    """Verify every file in vendor/ against VENDOR.lock offline."""
    vendor_dir = root / "vendor"
    lock_path = vendor_dir / "VENDOR.lock"
    errors: list[str] = []
    if not lock_path.is_file():
        return [f"Missing {lock_path}"]

    lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    entries = lock_doc.get("files", [])
    expected_paths: set[str] = set()

    for entry in entries:
        rel = entry["path"]
        expected_paths.add(rel)
        fpath = vendor_dir / rel
        if not fpath.is_file():
            errors.append(f"Missing vendored file: {rel}")
            continue
        actual_sha = sha256_file(fpath)
        if actual_sha != entry["sha256"]:
            errors.append(
                f"SHA-256 mismatch for {rel}: expected {entry['sha256']}, got {actual_sha}"
            )
        actual_size = fpath.stat().st_size
        if actual_size != entry["size"]:
            errors.append(f"Size mismatch for {rel}: expected {entry['size']}, got {actual_size}")

    actual_paths = {
        p.relative_to(vendor_dir).as_posix()
        for p in vendor_dir.rglob("*")
        if p.is_file() and p != lock_path
    }
    extra = sorted(actual_paths - expected_paths)
    if extra:
        errors.append(f"Unexpected extra files in vendor/: {extra}")

    return errors


def verify_pypi(root: Path) -> list[str]:
    """Verify vendored wheel sha256 against PyPI JSON API."""
    config = load_config(root)
    version = config["tool"]["version"]
    pypi_json_url = config["tool"]["pypi_json_url"]
    wheel_name, _, expected_sha = fetch_pypi_wheel_info(pypi_json_url, version)
    wheel_path = root / "vendor" / wheel_name
    if not wheel_path.is_file():
        return [f"Missing vendored wheel: {wheel_path}"]
    actual_sha = sha256_file(wheel_path)
    if actual_sha != expected_sha:
        return [f"Wheel sha256 mismatch vs PyPI: expected {expected_sha}, got {actual_sha}"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage vendored artifacts for credactor.dev.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Site repository root.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify vendor/ contents and sha256 checksums against VENDOR.lock.",
    )
    parser.add_argument(
        "--verify-pypi",
        action="store_true",
        help="Verify vendored credactor wheel sha256 against PyPI JSON API.",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    if args.verify or args.verify_pypi:
        errors: list[str] = []
        if args.verify:
            errors.extend(verify_vendor_offline(root))
        if args.verify_pypi:
            errors.extend(verify_pypi(root))
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print("Vendor verification passed.")
        return 0

    refresh_vendor(root)
    errors = verify_vendor_offline(root)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
