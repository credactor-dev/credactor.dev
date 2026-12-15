#!/usr/bin/env python3
"""Local development server for dist/ enforcing Cloudflare Pages _headers rules."""

from __future__ import annotations

import argparse
import functools
import http.server
import posixpath
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class HeaderOp:
    detach: bool
    name: str
    value: str | None = None


@dataclass(frozen=True)
class HeaderRule:
    pattern: str
    ops: tuple[HeaderOp, ...]


def parse_headers_file(text: str) -> list[HeaderRule]:
    """Parse a Cloudflare Pages _headers file into ordered HeaderRule objects."""
    rules: list[HeaderRule] = []
    current_pattern: str | None = None
    current_ops: list[HeaderOp] = []

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            if current_pattern is not None:
                rules.append(HeaderRule(pattern=current_pattern, ops=tuple(current_ops)))
            current_pattern = raw_line.strip()
            current_ops = []
            continue

        if current_pattern is None:
            raise ValueError(f"Header line without preceding path pattern: {raw_line!r}")

        line = raw_line.strip()
        if line.startswith("!"):
            name = line[1:].strip()
            if not name:
                raise ValueError(f"Empty header detach directive: {raw_line!r}")
            current_ops.append(HeaderOp(detach=True, name=name))
        elif ":" in line:
            name, _, val = line.partition(":")
            current_ops.append(HeaderOp(detach=False, name=name.strip(), value=val.strip()))
        else:
            raise ValueError(f"Invalid header line: {raw_line!r}")

    if current_pattern is not None:
        rules.append(HeaderRule(pattern=current_pattern, ops=tuple(current_ops)))
    return rules


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    """Convert Cloudflare wildcard pattern into anchored regex."""
    # Replace :placeholder segments and * wildcards
    parts: list[str] = ["^"]
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            parts.append(".*")
            i += 1
        elif ch == ":":
            j = i + 1
            while j < len(pattern) and (pattern[j].isalnum() or pattern[j] == "_"):
                j += 1
            parts.append(r"[^/.]+")
            i = j
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _rule_matches(pattern: str, req_path: str, host: str = "") -> bool:
    if pattern.startswith("https://") or pattern.startswith("http://"):
        if not host:
            return False
        parsed = urllib.parse.urlsplit(pattern)
        scheme_host = f"{parsed.scheme}://{host}"
        host_pat = f"{parsed.scheme}://{parsed.netloc}"
        if not _compile_pattern(host_pat).match(scheme_host):
            return False
        path_pat = parsed.path or "/*"
        return bool(_compile_pattern(path_pat).match(req_path))
    return bool(_compile_pattern(pattern).match(req_path))


def resolve_headers_for_path(
    rules: list[HeaderRule], req_path: str, host: str = ""
) -> list[tuple[str, str]]:
    """Compute final headers for req_path matching Cloudflare Pages merge and detach rules."""
    order: list[str] = []
    values: dict[str, list[str]] = {}
    canonical_names: dict[str, str] = {}

    for rule in rules:
        if not _rule_matches(rule.pattern, req_path, host):
            continue
        for op in rule.ops:
            key = op.name.lower()
            if op.detach:
                if key in values:
                    del values[key]
                    del canonical_names[key]
                    order = [k for k in order if k != key]
            else:
                if key not in values:
                    order.append(key)
                    canonical_names[key] = op.name
                    values[key] = []
                if op.value is not None:
                    values[key].append(op.value)

    return [(canonical_names[k], ", ".join(values[k])) for k in order]


class HeaderEnforcingHandler(http.server.SimpleHTTPRequestHandler):
    """Static file handler that serves custom 404.html and enforces _headers."""

    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".woff2": "font/woff2",
        ".mjs": "application/javascript; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".svg": "image/svg+xml",
        ".json": "application/json; charset=utf-8",
        ".txt": "text/plain; charset=utf-8",
        ".xml": "application/xml; charset=utf-8",
        ".html": "text/html; charset=utf-8",
    }

    def __init__(self, *args, directory: str, header_rules: list[HeaderRule], **kwargs):
        self.header_rules = header_rules
        super().__init__(*args, directory=directory, **kwargs)

    def end_headers(self) -> None:
        raw_path = urllib.parse.urlsplit(self.path).path or "/"
        norm_path = posixpath.normpath(raw_path)
        if raw_path.endswith("/") and not norm_path.endswith("/"):
            norm_path += "/"
        host = self.headers.get("Host", "")
        for name, value in resolve_headers_for_path(self.header_rules, norm_path, host):
            self.send_header(name, value)
        super().end_headers()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        if code == 404:
            not_found = Path(self.directory) / "404.html"
            if not_found.is_file():
                body = not_found.read_bytes()
                self.send_response(404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                return
        super().send_error(code, message, explain)


def create_server(dist_dir: Path, headers_path: Path, host: str = "127.0.0.1", port: int = 8000):
    """Build and return an HTTP server instance for dist_dir."""
    rules = parse_headers_file(headers_path.read_text(encoding="utf-8"))
    handler = functools.partial(
        HeaderEnforcingHandler,
        directory=str(dist_dir),
        header_rules=rules,
    )
    return http.server.ThreadingHTTPServer((host, port), handler)


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Serve dist/ locally with _headers applied.")
    parser.add_argument("--dist", type=Path, default=root / "dist", help="Built dist directory.")
    parser.add_argument("--headers", type=Path, default=None, help="Path to _headers file.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    args = parser.parse_args(argv)

    dist_dir = args.dist.resolve()
    if not dist_dir.is_dir():
        raise SystemExit(f"dist directory does not exist: {dist_dir}. Run build.py first.")

    headers_path = args.headers
    if headers_path is None:
        candidate = dist_dir / "_headers"
        headers_path = candidate if candidate.is_file() else root / "_headers"

    httpd = create_server(dist_dir, headers_path, args.host, args.port)
    print(f"Serving {dist_dir} at http://{args.host}:{httpd.server_address[1]}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
