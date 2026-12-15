#!/usr/bin/env python3
"""Verify live or locally served credactor.dev headers, CSP, security.txt, and asset hosts."""

from __future__ import annotations

import argparse
import datetime
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

REQUIRED_HEADERS: dict[str, str] = {
    "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "x-frame-options": "DENY",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}

RESOURCE_LINK_RELS = {
    "stylesheet",
    "icon",
    "shortcut",
    "preload",
    "modulepreload",
    "prefetch",
    "manifest",
    "apple-touch-icon",
}


class _AssetHostParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.resource_urls: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in ("script", "img", "video", "audio", "source", "iframe", "embed"):
            src = attr_map.get("src", "").strip()
            if src:
                self.resource_urls.append((t, src))
        elif t == "link":
            rels = set(attr_map.get("rel", "").lower().split())
            href = attr_map.get("href", "").strip()
            if rels & RESOURCE_LINK_RELS and href:
                self.resource_urls.append((t, href))
        elif t == "object":
            data_url = attr_map.get("data", "").strip()
            if data_url:
                self.resource_urls.append((t, data_url))


def _fetch(url: str, *, accept_encoding: str | None = None) -> tuple[int, object, bytes]:
    headers = {"User-Agent": "credactor-dev-live-check/1.0"}
    if accept_encoding:
        headers["Accept-Encoding"] = accept_encoding
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, err.headers, err.read()
        finally:
            err.close()


def _parse_csp_directives(csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


def _check_security_headers(path: str, headers, *, playground: bool) -> list[str]:
    errors: list[str] = []
    for name, expected in REQUIRED_HEADERS.items():
        vals = headers.get_all(name) or []
        if len(vals) != 1:
            errors.append(f"{path}: expected 1 {name} header, got {len(vals)}")
            continue
        if vals[0].strip() != expected:
            errors.append(f"{path}: {name} mismatch: expected {expected!r}, got {vals[0]!r}")

    csps = headers.get_all("content-security-policy") or []
    if len(csps) != 1:
        errors.append(f"{path}: expected exactly 1 Content-Security-Policy header, got {len(csps)}")
        return errors

    csp_val = csps[0]
    if "'unsafe-inline'" in csp_val or "'unsafe-eval'" in csp_val:
        errors.append(f"{path}: forbidden unsafe CSP source in {csp_val!r}")

    dirs = _parse_csp_directives(csp_val)
    if dirs.get("default-src") != ["'none'"]:
        errors.append(f"{path}: CSP default-src must be 'none', got {dirs.get('default-src')}")
    if dirs.get("base-uri") != ["'none'"] or dirs.get("form-action") != ["'none'"] or dirs.get("frame-ancestors") != ["'none'"]:
        errors.append(f"{path}: CSP missing base-uri/form-action/frame-ancestors 'none'")

    script_src = dirs.get("script-src", [])
    if playground:
        if script_src != ["'self'", "'wasm-unsafe-eval'"]:
            errors.append(f"{path}: playground CSP script-src mismatch: {script_src}")
        if dirs.get("worker-src") != ["'self'"]:
            errors.append(f"{path}: playground CSP worker-src must be 'self', got {dirs.get('worker-src')}")
    else:
        if script_src != ["'self'"]:
            errors.append(f"{path}: strict CSP script-src must be ['\\'self\\''], got {script_src}")
        if "'wasm-unsafe-eval'" in csp_val:
            errors.append(f"{path}: non-playground CSP must not include 'wasm-unsafe-eval'")
    return errors


def _parse_iso_utc(raw: str) -> datetime.datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


DOWNLOAD_LABEL_RE = re.compile(r"Python \(about (\d+) MB\)")


def check_live_site(
    base_url: str,
    *,
    pyodide_version: str = "314.0.8",
    tool_version: str = "2.7.5",
    expected_download_mb: int | None = None,
    now: datetime.datetime | None = None,
    min_expires_days: int = 60,
) -> list[str]:
    """Run all live checks against base_url and return a list of error strings."""
    base = base_url.rstrip("/")
    target_host = (urllib.parse.urlsplit(base).hostname or "").lower()
    allowed_hosts = {"credactor.dev", target_host}
    errors: list[str] = []

    # 1. Required paths and headers
    paths_to_check = (
        ("/", False),
        ("/try/", True),
        ("/try/worker.js", True),
    )
    home_body = b""
    try_body = b""
    for path, is_playground in paths_to_check:
        status, hdrs, body = _fetch(base + path)
        if status != 200:
            errors.append(f"{path}: expected HTTP 200, got {status}")
            continue
        errors.extend(_check_security_headers(path, hdrs, playground=is_playground))
        if path == "/":
            home_body = body
        elif path == "/try/":
            try_body = body

    # 2. Home page external resource check
    if home_body:
        parser = _AssetHostParser()
        parser.feed(home_body.decode("utf-8", errors="replace"))
        parser.close()
        for tag_name, url_ref in parser.resource_urls:
            if url_ref.startswith(("http://", "https://", "//")):
                parsed = urllib.parse.urlsplit("https:" + url_ref if url_ref.startswith("//") else url_ref)
                host = (parsed.hostname or "").lower()
                if host not in allowed_hosts:
                    errors.append(f"/: <{tag_name}> loads third-party host {host!r} ({url_ref})")

    # 3. Pyodide .wasm MIME type and cache policy
    wasm_path = f"/vendor/pyodide/{pyodide_version}/pyodide.asm.wasm"
    req = urllib.request.Request(
        base + wasm_path,
        method="HEAD",
        headers={"User-Agent": "credactor-dev-live-check/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            ctype = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/wasm":
                errors.append(f"{wasm_path}: expected Content-Type application/wasm, got {ctype!r}")
            cc = resp.headers.get("Cache-Control") or ""
            if "immutable" not in cc:
                errors.append(f"{wasm_path}: expected immutable Cache-Control, got {cc!r}")
    except urllib.error.HTTPError as err:
        errors.append(f"{wasm_path}: HTTP {err.code}")
        err.close()

    # 3b. Playground download label vs actual wire transfer size
    if try_body:
        try_text = try_body.decode("utf-8", errors="replace")
        label_match = DOWNLOAD_LABEL_RE.search(try_text)
        if not label_match:
            errors.append("/try/: missing 'Python (about N MB)' download label")
        else:
            shown_mb = int(label_match.group(1))
            if expected_download_mb is not None and shown_mb != expected_download_mb:
                errors.append(
                    f"/try/: download label shows {shown_mb} MB, site.toml expects {expected_download_mb} MB"
                )
            runtime_assets = (
                f"/vendor/pyodide/{pyodide_version}/pyodide.js",
                f"/vendor/pyodide/{pyodide_version}/pyodide-lock.json",
                f"/vendor/pyodide/{pyodide_version}/pyodide.asm.mjs",
                f"/vendor/pyodide/{pyodide_version}/pyodide.asm.wasm",
                f"/vendor/pyodide/{pyodide_version}/python_stdlib.zip",
                f"/vendor/credactor-{tool_version}-py3-none-any.whl",
            )
            total_wire_bytes = 0
            any_compressed = False
            asset_ok = True
            for asset_path in runtime_assets:
                a_status, a_hdrs, a_body = _fetch(base + asset_path, accept_encoding="br, gzip")
                if a_status != 200 or not a_body:
                    errors.append(f"{asset_path}: expected non-empty HTTP 200, got {a_status} ({len(a_body)} bytes)")
                    asset_ok = False
                    continue
                total_wire_bytes += len(a_body)
                enc = (a_hdrs.get("Content-Encoding") or "").split(",", 1)[0].strip().lower()
                if enc not in ("", "identity"):
                    any_compressed = True
            if asset_ok:
                if any_compressed:
                    wire_mb = total_wire_bytes / 1_000_000
                    if abs(wire_mb - shown_mb) > 1.0:
                        errors.append(
                            f"/try/: download label shows about {shown_mb} MB, but compressed transfer is "
                            f"{wire_mb:.2f} MB ({total_wire_bytes} bytes)"
                        )
                else:
                    uncompressed_mb = max(1, round(total_wire_bytes / 1_000_000))
                    if shown_mb > uncompressed_mb:
                        errors.append(
                            f"/try/: download label ({shown_mb} MB) exceeds uncompressed runtime size ({uncompressed_mb} MB)"
                        )

    # 4. security.txt RFC 9116 fields and Expires > 60 days
    sec_status, _, sec_body = _fetch(base + "/.well-known/security.txt")
    if sec_status != 200:
        errors.append(f"/.well-known/security.txt: expected HTTP 200, got {sec_status}")
    else:
        contacts: list[str] = []
        expires_val: str | None = None
        has_canonical = False
        has_policy = False
        for raw_line in sec_body.decode("utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            key, _, val = line.partition(":")
            k = key.strip().lower()
            v = val.strip()
            if k == "contact":
                contacts.append(v)
            elif k == "expires":
                expires_val = v
            elif k == "canonical":
                has_canonical = v == "https://credactor.dev/.well-known/security.txt"
            elif k == "policy" and v:
                has_policy = True

        if len(contacts) < 2 or "advisories" not in contacts[0] or not contacts[1].startswith("mailto:"):
            errors.append(f"security.txt Contact order invalid: {contacts!r}")
        if not has_canonical:
            errors.append("security.txt missing Canonical: https://credactor.dev/.well-known/security.txt")
        if not has_policy:
            errors.append("security.txt missing Policy field")
        if not expires_val:
            errors.append("security.txt missing Expires field")
        else:
            try:
                exp_dt = _parse_iso_utc(expires_val)
                ref_now = now or datetime.datetime.now(datetime.timezone.utc)
                remaining = exp_dt - ref_now
                if remaining <= datetime.timedelta(days=min_expires_days):
                    errors.append(
                        f"security.txt Expires too soon ({expires_val}, {remaining.days} days remaining; "
                        f"rebuild required)"
                    )
            except ValueError as exc:
                errors.append(f"security.txt unparseable Expires {expires_val!r}: {exc}")

    return errors


def _load_site_defaults(root: Path) -> tuple[str, str, int | None]:
    cfg = root / "site.toml"
    if cfg.is_file():
        with cfg.open("rb") as fh:
            data = tomllib.load(fh)
        pg = data.get("playground", {})
        tl = data.get("tool", {})
        pyodide_ver = str(pg.get("pyodide_version") or "314.0.8")
        tool_ver = str(tl.get("version") or "2.7.5")
        raw_mb = pg.get("download_mb")
        dl_mb = raw_mb if isinstance(raw_mb, int) and not isinstance(raw_mb, bool) else None
        return pyodide_ver, tool_ver, dl_mb
    return "314.0.8", "2.7.5", None


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Verify live site security headers and metadata.")
    parser.add_argument(
        "--url",
        default="https://credactor.dev",
        help="Base URL to check (default: https://credactor.dev).",
    )
    parser.add_argument(
        "--min-expires-days",
        type=int,
        default=60,
        help="Minimum remaining days required on security.txt Expires (default: 60).",
    )
    args = parser.parse_args(argv)
    pyodide_ver, tool_ver, dl_mb = _load_site_defaults(root)
    errors = check_live_site(
        args.url,
        pyodide_version=pyodide_ver,
        tool_version=tool_ver,
        expected_download_mb=dl_mb,
        min_expires_days=args.min_expires_days,
    )
    if errors:
        for err in errors:
            print(f"LIVE CHECK FAILED: {err}", file=sys.stderr)
        return 1
    print(f"Live checks passed for {args.url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
