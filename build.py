#!/usr/bin/env python3
"""Static site generator and verification checks for credactor.dev."""

from __future__ import annotations

import argparse
import base64
import datetime
import email.parser
import hashlib
import html
import importlib
import json
import posixpath
import re
import shlex
import shutil
import string
import subprocess
import sys
import tomllib
import urllib.parse
import zipfile
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

from markdown_it import MarkdownIt

DOC_PAGE_MAP: dict[str, str] = {
    "docs/setup.md": "/docs/setup/",
    "docs/manual.md": "/docs/manual/",
    "docs/ci_integration.md": "/docs/ci/",
    "docs/examples.md": "/docs/examples/",
    "docs/security.md": "/docs/security-model/",
    "docs/DISCLAIMER.md": "/docs/disclaimer/",
    "CONTRIBUTING.md": "/docs/contributing/",
    "SECURITY.md": "/security/",
    "CHANGELOG.md": "/changelog/",
}

UNRENDERED_REPO_FILES: set[str] = {
    "LICENSE",
    "scripts/audit_wheel.py",
    ".gitignore",
}

COMMENT_LANGS: set[str] = {
    "",
    "bash",
    "sh",
    "shell",
    "python",
    "py",
    "toml",
    "yaml",
    "yml",
    "text",
}


class BuildError(Exception):
    """Raised when build inputs or output checks fail."""


INIT_VERSION_RE = re.compile(r"""^__version__\s*=\s*['"]([^'"]+)['"]""", re.MULTILINE)
CHANGELOG_HEADING_RE = re.compile(
    r"""^##\s+\[([^\]]+)\]\s*-\s*(\d{4}-\d{2}-\d{2})\s*$""",
    re.MULTILINE,
)
# The site shows a released tag, so an empty Unreleased section says nothing.
EMPTY_UNRELEASED_RE = re.compile(r"^## \[Unreleased\]\s*(?=^## )", re.MULTILINE)
CHANGELOG_INLINE_RE = re.compile(r"""^\[?(\d+\.\d+\.\d+)\]?\s*-\s*\d{4}-\d{2}-\d{2}$""")
SHORTCODE_RE = re.compile(r""":[A-Za-z0-9_+-]+:""")
CODE_TOKEN_RE = re.compile(r"""(\[(?:CRITICAL|HIGH|MEDIUM|LOW|REDACTED)\])""")
SEVERITY_CLASS_MAP: dict[str, str] = {
    "[CRITICAL]": "sev-critical",
    "[HIGH]": "sev-high",
    "[MEDIUM]": "sev-medium",
    "[LOW]": "sev-low",
    "[REDACTED]": "redacted-mark",
}


@dataclass(frozen=True)
class HeadingInfo:
    level: int
    slug: str
    text: str
    short_anchor: str | None = None


@dataclass(frozen=True)
class RenderedDoc:
    source_rel: str
    site_path: str
    title: str
    html: str
    heading_ids: set[str]
    headings: list[HeadingInfo]
    internal_links: list[str]


@dataclass(frozen=True)
class FlagEntry:
    group: str
    anchor: str
    option_strings: tuple[str, ...]
    metavar: str | None
    choices: tuple[str, ...] | None
    default: str | None
    help_text: str
    manual_href: str


FLAG_MANUAL_ANCHORS: dict[str, str] = {
    "help": "/docs/manual/#flag-quick-reference",
    "version": "/docs/manual/#flag-quick-reference",
    "dry-run": "/docs/manual/#--dry-run",
    "ci": "/docs/manual/#--ci",
    "fix-all": "/docs/manual/#--fix-all----yes",
    "yes": "/docs/manual/#--fix-all----yes",
    "staged": "/docs/manual/#--staged",
    "scan-history": "/docs/manual/#--scan-history",
    "format": "/docs/manual/#output-formats",
    "no-color": "/docs/manual/#--format-text-default",
    "replace-with": "/docs/manual/#replacement-strategies",
    "replacement": "/docs/manual/#replacement-strategies",
    "no-backup": "/docs/manual/#backup--safety",
    "secure-backup-dir": "/docs/manual/#backup--safety",
    "secure-delete": "/docs/manual/#what---secure-delete-does",
    "config": "/docs/manual/#--config-path",
    "scan-json": "/docs/manual/#--scan-json",
    "fail-on-error": "/docs/manual/#--fail-on-error",
    "verbose": "/docs/manual/#--verbose---v",
    "from-gitleaks": "/docs/manual/#external-scanner-ingestion",
    "from-trufflehog": "/docs/manual/#external-scanner-ingestion",
    "from-betterleaks": "/docs/manual/#external-scanner-ingestion",
}

GROUP_DISPLAY_NAMES: dict[str, str] = {
    "options": "General",
}


def group_display_name(title: str) -> str:
    """Return the heading shown for a parser argument group, in sentence case."""
    if title in GROUP_DISPLAY_NAMES:
        return GROUP_DISPLAY_NAMES[title]
    return title[:1].upper() + title[1:]


GROUP_MANUAL_ANCHORS: dict[str, str] = {
    "scan mode": "/docs/manual/#scan-modes",
    "output": "/docs/manual/#output-formats",
    "replacement and backup": "/docs/manual/#replacement-strategies",
    "configuration": "/docs/manual/#configuration",
    "external tool ingestion": "/docs/manual/#external-scanner-ingestion",
}


def load_config(root: Path) -> dict:
    """Load and return site.toml from root."""
    cfg_path = root / "site.toml"
    if not cfg_path.is_file():
        raise BuildError(f"Missing configuration file: {cfg_path}")
    with cfg_path.open("rb") as fh:
        return tomllib.load(fh)


def ensure_tool_checkout(root: Path, config: dict) -> Path:
    """Ensure tool/ exists at the exact commit SHA configured in site.toml."""
    tool_cfg = config["tool"]
    expected_sha = tool_cfg["sha"]
    expected_tag = tool_cfg["tag"]
    repo_url = tool_cfg["repo_url"]
    tool_dir = root / "tool"

    has_git = (tool_dir / ".git").exists()
    has_pkg = (tool_dir / "credactor" / "__init__.py").is_file()

    if not has_git or not has_pkg:
        if tool_dir.exists() and not any(tool_dir.iterdir()):
            tool_dir.rmdir()
        if not tool_dir.exists():
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--branch", expected_tag, repo_url, str(tool_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise BuildError(
                    f"Failed to clone {repo_url}@{expected_tag} into {tool_dir}: {proc.stderr.strip()}"
                )
        else:
            raise BuildError(f"Tool directory exists without valid checkout: {tool_dir}")

    head_proc = subprocess.run(
        ["git", "-C", str(tool_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if head_proc.returncode != 0:
        raise BuildError(f"Failed to read git HEAD in {tool_dir}: {head_proc.stderr.strip()}")
    actual_sha = head_proc.stdout.strip()
    if actual_sha != expected_sha:
        raise BuildError(
            f"Tool checkout HEAD mismatch: expected {expected_sha}, got {actual_sha}"
        )
    return tool_dir


def parse_latest_changelog(changelog_path: Path) -> tuple[str, str]:
    """Return (version, release_date) from the newest version heading in CHANGELOG.md."""
    if not changelog_path.is_file():
        raise BuildError(f"Missing CHANGELOG.md: {changelog_path}")
    text = changelog_path.read_text(encoding="utf-8")
    for match in CHANGELOG_HEADING_RE.finditer(text):
        ver, date_str = match.group(1), match.group(2)
        if ver.lower() == "unreleased":
            continue
        return ver, date_str
    raise BuildError(f"No release heading found in {changelog_path}")


def read_wheel_metadata_version(wheel_path: Path) -> str:
    """Read Version from *.dist-info/METADATA inside a wheel archive."""
    if not wheel_path.is_file():
        raise BuildError(f"Missing wheel file: {wheel_path}")
    with zipfile.ZipFile(wheel_path, "r") as zf:
        metadata_names = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise BuildError(
                f"Expected 1 METADATA entry in {wheel_path.name}, found {len(metadata_names)}"
            )
        raw = zf.read(metadata_names[0]).decode("utf-8")
    msg = email.parser.Parser().parsestr(raw)
    version = msg.get("Version")
    if not version:
        raise BuildError(f"Wheel METADATA missing Version header: {wheel_path.name}")
    return version.strip()


def verify_versions_and_shas(root: Path, config: dict) -> dict[str, str]:
    """Verify tool version, tag, SHA, changelog date, and vendored wheel metadata agree."""
    tool_cfg = config["tool"]
    expected_version = tool_cfg["version"]
    expected_tag = tool_cfg["tag"]
    expected_date = tool_cfg["release_date"]

    if expected_tag != f"v{expected_version}":
        raise BuildError(
            f"site.toml tag {expected_tag!r} does not match version {expected_version!r}"
        )

    tool_dir = ensure_tool_checkout(root, config)

    init_path = tool_dir / "credactor" / "__init__.py"
    if not init_path.is_file():
        raise BuildError(f"Missing {init_path}")
    init_match = INIT_VERSION_RE.search(init_path.read_text(encoding="utf-8"))
    if not init_match:
        raise BuildError(f"Could not find __version__ in {init_path}")
    init_version = init_match.group(1)
    if init_version != expected_version:
        raise BuildError(
            f"credactor/__init__.py __version__ mismatch: expected {expected_version}, got {init_version}"
        )

    cl_version, cl_date = parse_latest_changelog(tool_dir / "CHANGELOG.md")
    if cl_version != expected_version:
        raise BuildError(
            f"CHANGELOG.md latest version mismatch: expected {expected_version}, got {cl_version}"
        )
    if cl_date != expected_date:
        raise BuildError(
            f"CHANGELOG.md release date mismatch: expected {expected_date}, got {cl_date}"
        )

    vendor_dir = root / "vendor"
    wheels = sorted(vendor_dir.glob("credactor-*-py3-none-any.whl")) if vendor_dir.is_dir() else []
    expected_wheel_name = f"credactor-{expected_version}-py3-none-any.whl"
    if len(wheels) != 1 or wheels[0].name != expected_wheel_name:
        found = [w.name for w in wheels]
        raise BuildError(
            f"Vendored wheel mismatch: expected [{expected_wheel_name}], found {found}"
        )

    wheel_version = read_wheel_metadata_version(wheels[0])
    if wheel_version != expected_version:
        raise BuildError(
            f"Wheel METADATA Version mismatch: expected {expected_version}, got {wheel_version}"
        )

    return {
        "version": expected_version,
        "tag": expected_tag,
        "sha": tool_cfg["sha"],
        "release_date": expected_date,
        "wheel": wheels[0].name,
    }


def github_slug(text: str, seen: dict[str, int] | None = None) -> str:
    """Compute GitHub-compatible heading anchor slug with optional duplicate suffixing."""
    lowered = text.lower()
    kept = "".join(ch for ch in lowered if ch.isalnum() or ch in (" ", "-", "_"))
    base = kept.replace(" ", "-")
    if seen is None:
        return base
    if base not in seen:
        seen[base] = 0
        return base
    seen[base] += 1
    return f"{base}-{seen[base]}"


def _find_comment_start(line: str, lang: str) -> int | None:
    """Return index where a # comment starts on line outside quotes, or None."""
    if lang not in COMMENT_LANGS:
        return None
    if line.startswith("#!"):
        return None
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and (in_single or in_double):
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return idx
    return None


def _style_severity_and_redacted(escaped_text: str) -> str:
    parts = CODE_TOKEN_RE.split(escaped_text)
    if len(parts) == 1:
        return escaped_text
    out: list[str] = []
    for part in parts:
        cls = SEVERITY_CLASS_MAP.get(part)
        if cls:
            out.append(f'<span class="{cls}">{part}</span>')
        else:
            out.append(part)
    return "".join(out)


def highlight_code_block(content: str, lang: str) -> str:
    """Format code content with muted # comments, severity tags, and [REDACTED] spans."""
    norm_lang = lang.strip().split()[0].lower() if lang.strip() else ""
    lines = content.splitlines(keepends=True)
    rendered: list[str] = []
    for raw_line in lines:
        if raw_line.endswith("\r\n"):
            body, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            body, eol = raw_line[:-1], "\n"
        else:
            body, eol = raw_line, ""

        c_idx = _find_comment_start(body, norm_lang)
        if c_idx is None:
            styled = _style_severity_and_redacted(html.escape(body, quote=False))
        else:
            prefix = _style_severity_and_redacted(html.escape(body[:c_idx], quote=False))
            comment_html = f'<span class="code-comment">{html.escape(body[c_idx:], quote=False)}</span>'
            styled = prefix + comment_html
        rendered.append(styled + eol)
    return "".join(rendered)


def replace_shortcodes_outside_code(text: str, source_rel: str) -> str:
    """Replace :white_check_mark: and :x: with Yes/No and fail on any other :shortcode:."""
    replaced = text.replace(":white_check_mark:", "Yes").replace(":x:", "No")
    bad = SHORTCODE_RE.search(replaced)
    if bad:
        raise BuildError(f"Unsupported emoji shortcode {bad.group(0)!r} in {source_rel}")
    return replaced


def rewrite_doc_link(
    href: str,
    source_rel: str,
    repo_url: str,
    tag: str,
    tool_dir: Path | None = None,
) -> tuple[str, bool]:
    """Rewrite tool doc link via fixed map. Return (new_href, is_internal)."""
    if not href:
        raise BuildError(f"Empty link href in {source_rel}")
    if href.startswith("#"):
        return href, True
    if href.startswith(("mailto:", "tel:")):
        return href, False

    blob_main_prefix = repo_url.rstrip("/") + "/blob/main/"
    if href.startswith(("http://", "https://")):
        if href.startswith(blob_main_prefix):
            rest = href[len(blob_main_prefix) :]
            path_part, sep, frag = rest.partition("#")
            suffix = f"#{frag}" if sep else ""
            if path_part in DOC_PAGE_MAP:
                return DOC_PAGE_MAP[path_part] + suffix, True
            if path_part in UNRENDERED_REPO_FILES:
                return f"{repo_url.rstrip('/')}/blob/{tag}/{path_part}{suffix}", False
            raise BuildError(
                f"Unmapped blob/main repo link {href!r} in {source_rel}"
            )
        return href, False

    path_part, sep, frag = href.partition("#")
    suffix = f"#{frag}" if sep else ""
    base_dir = posixpath.dirname(source_rel)
    joined = posixpath.join(base_dir, path_part) if base_dir else path_part
    normalized = posixpath.normpath(joined)

    if normalized == ".." or normalized.startswith("../"):
        raise BuildError(f"Relative link escapes repo root: {href!r} in {source_rel}")

    if normalized in DOC_PAGE_MAP:
        return DOC_PAGE_MAP[normalized] + suffix, True

    if normalized in UNRENDERED_REPO_FILES:
        if tool_dir is not None and not (tool_dir / normalized).exists():
            raise BuildError(f"Missing unrendered repo target {normalized!r} linked from {source_rel}")
        return f"{repo_url.rstrip('/')}/blob/{tag}/{normalized}{suffix}", False

    raise BuildError(f"Unmapped relative link {href!r} (resolved {normalized!r}) in {source_rel}")


# Plain Markdown copies served next to the HTML pages, for AI tools and anyone
# who wants the source text. Tool docs are served as written, with links made
# absolute; the trust page is converted from its rendered HTML.
MARKDOWN_COPIES: dict[str, str] = {
    "docs/manual.md": "/docs/manual.md",
    "docs/setup.md": "/docs/setup.md",
    "docs/DISCLAIMER.md": "/docs/disclaimer.md",
}
TRUST_MARKDOWN_PATH = "/trust.md"
MARKDOWN_ALTERNATES: dict[str, str] = {
    **{DOC_PAGE_MAP[src]: md_path for src, md_path in MARKDOWN_COPIES.items()},
    "/trust/": TRUST_MARKDOWN_PATH,
}

_MD_LINK_TARGET_RE = re.compile(r"\]\(([^)\s]+)((?:\s+\"[^\"]*\")?)\)")
_MD_REF_DEF_RE = re.compile(r"^(\s{0,3}\[[^\]]+\]:\s*)(\S+)(.*)$")
_MD_CODE_SPAN_RE = re.compile(r"(`+)[^`]*?\1")
_MD_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


def _absolute_site_href(href: str, site_url: str) -> str:
    return site_url.rstrip("/") + href if href.startswith("/") else href


def markdown_copy_of_tool_doc(
    text: str,
    source_rel: str,
    *,
    repo_url: str,
    tag: str,
    site_url: str,
    tool_dir: Path | None = None,
) -> str:
    """Return a tool doc's Markdown with every relative link made absolute."""
    rewritten: set[str] = set()

    def fix(href: str) -> str:
        if href.startswith("#"):
            return href
        new_href, _internal = rewrite_doc_link(href, source_rel, repo_url, tag, tool_dir)
        rewritten.add(href)
        return _absolute_site_href(new_href, site_url)

    out_lines: list[str] = []
    fence: str | None = None
    for line in text.splitlines(keepends=True):
        fence_match = _MD_FENCE_RE.match(line)
        if fence is not None:
            if fence_match and fence_match.group(1)[0] == fence[0] and len(fence_match.group(1)) >= len(fence):
                fence = None
            out_lines.append(line)
            continue
        if fence_match:
            fence = fence_match.group(1)
            out_lines.append(line)
            continue
        ref = _MD_REF_DEF_RE.match(line.rstrip("\n"))
        if ref:
            out_lines.append(ref.group(1) + fix(ref.group(2)) + ref.group(3) + ("\n" if line.endswith("\n") else ""))
            continue
        code_spans = [m.span() for m in _MD_CODE_SPAN_RE.finditer(line)]

        def replace(m: re.Match[str]) -> str:
            if any(start <= m.start() < end for start, end in code_spans):
                return m.group(0)
            return "](" + fix(m.group(1)) + m.group(2) + ")"

        out_lines.append(_MD_LINK_TARGET_RE.sub(replace, line))

    # Every relative link markdown-it sees must have been rewritten above.
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    for token in md.parse(text):
        for child in token.children or []:
            if child.type != "link_open":
                continue
            href = str(child.attrs.get("href", ""))
            if href and not href.startswith(("#", "http://", "https://", "mailto:")) and href not in rewritten:
                raise BuildError(f"Link {href!r} in {source_rel} was not rewritten for the Markdown copy")

    web_url = _absolute_site_href(DOC_PAGE_MAP[source_rel], site_url)
    header = f"> Credactor {tag.lstrip('v')} documentation, from `{source_rel}` at {tag}. Web version: {web_url}\n\n"
    return header + "".join(out_lines)


class _MarkdownFromHTML(HTMLParser):
    """Convert the trust page's <article> to Markdown. Handles only the
    elements that page uses, and fails on anything it doesn't know."""

    BLOCKS = {"h1": "# ", "h2": "## ", "h3": "### ", "p": "", "li": "- "}
    SKIP = {"button", "svg", "aside"}
    CONTAINERS = {"article", "div", "ul", "thead", "tbody", "span", "samp", "br"}

    def __init__(self, site_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.site_url = site_url
        self.blocks: list[str] = []
        self.inline: list[str] | None = None
        self.prefix = ""
        self.in_article = False
        self.skip: list[str] = []
        self.links: list[str] = []
        self.pre: list[str] | None = None
        self.pre_is_command = False
        self.table: list[list[str]] | None = None
        self.cell: list[str] | None = None
        self.label: list[str] | None = None

    def _sink(self) -> list[str] | None:
        if self.cell is not None:
            return self.cell
        if self.label is not None:
            return self.label
        return self.inline

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "article":
            self.in_article = True
            return
        if not self.in_article:
            return
        if self.skip or tag in self.SKIP or (tag == "a" and "heading-anchor" in (a.get("class") or "")):
            self.skip.append(tag)
            return
        if self.pre is not None:
            if "prompt-sigil" in (a.get("class") or ""):
                self.pre_is_command = True
            return
        if tag in self.BLOCKS:
            self.inline, self.prefix = [], self.BLOCKS[tag]
        elif tag == "pre":
            self.pre, self.pre_is_command = [], False
        elif tag == "code":
            sink = self._sink()
            if sink is not None:
                sink.append("`")
        elif tag == "strong":
            sink = self._sink()
            if sink is not None:
                sink.append("**")
        elif tag == "a":
            href = a.get("href") or ""
            self.links.append(_absolute_site_href(href, self.site_url))
            sink = self._sink()
            if sink is not None:
                sink.append("[")
        elif tag == "table":
            self.table = []
        elif tag == "tr":
            if self.table is not None:
                self.table.append([])
        elif tag in ("td", "th"):
            self.cell = []
        elif tag == "span" and "output-label" in (a.get("class") or ""):
            self.label = []
        elif tag not in self.CONTAINERS:
            raise BuildError(f"Trust page Markdown: unhandled <{tag}>")

    def handle_endtag(self, tag: str) -> None:
        if tag == "article":
            self.in_article = False
            return
        if not self.in_article:
            return
        if self.skip:
            if tag == self.skip[-1]:
                self.skip.pop()
            return
        if tag == "pre" and self.pre is not None:
            lang = "console" if self.pre_is_command else "text"
            self.blocks.append(f"```{lang}\n" + "".join(self.pre).strip("\n") + "\n```")
            self.pre = None
        elif self.pre is not None:
            return
        elif tag in self.BLOCKS and self.inline is not None:
            text = " ".join("".join(self.inline).split())
            if text:
                self.blocks.append(self.prefix + text)
            self.inline = None
        elif tag in ("code", "strong"):
            sink = self._sink()
            if sink is not None:
                sink.append("`" if tag == "code" else "**")
        elif tag == "a" and self.links:
            href = self.links.pop()
            sink = self._sink()
            if sink is not None:
                sink.append(f"]({href})")
        elif tag in ("td", "th") and self.cell is not None and self.table:
            self.table[-1].append(" ".join("".join(self.cell).split()))
            self.cell = None
        elif tag == "table" and self.table:
            header, *rows = self.table
            lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
            lines += ["| " + " | ".join(r) + " |" for r in rows]
            self.blocks.append("\n".join(lines))
            self.table = None
        elif tag == "span" and self.label is not None:
            text = " ".join("".join(self.label).split())
            self.blocks.append(text[:1].upper() + text[1:] + ":")
            self.label = None

    def handle_data(self, data: str) -> None:
        if not self.in_article or self.skip:
            return
        if self.pre is not None:
            self.pre.append(data)
            return
        sink = self._sink()
        if sink is not None:
            sink.append(data)

    def markdown(self) -> str:
        out = ""
        for i, block in enumerate(self.blocks):
            if i:
                same_list = block.startswith("- ") and self.blocks[i - 1].startswith("- ")
                out += "\n" if same_list else "\n\n"
            out += block
        return out + "\n"


def markdown_from_trust_html(body_html: str, *, site_url: str, version: str) -> str:
    parser = _MarkdownFromHTML(site_url)
    parser.feed(body_html)
    parser.close()
    web_url = _absolute_site_href("/trust/", site_url)
    return f"> Credactor {version}. Web version: {web_url}\n\n" + parser.markdown()


def check_plain_text_links(out_dir: Path, site_url: str, files: list[Path]) -> None:
    """Fail if a link to the site in llms.txt or a Markdown copy has no file in dist/."""
    link_re = re.compile(re.escape(site_url.rstrip("/")) + r"(/[^\s)>\]\"'`]*)?")
    for path in files:
        for match in link_re.finditer(path.read_text(encoding="utf-8")):
            url_path = (match.group(1) or "/").split("#", 1)[0]
            target = out_dir / url_path.lstrip("/")
            if url_path.endswith("/"):
                target = target / "index.html"
            if not target.is_file():
                raise BuildError(f"Broken link in {path.relative_to(out_dir)}: {match.group(0)}")


def _retitle_filename_link(children: list, open_pos: int, site_href: str) -> None:
    """Show the page title instead of a bare Markdown filename as link text.

    In the tool repository a link like [docs/security.md](docs/security.md)
    names a file. On this site the same link opens a page, so it reads better
    as "Security model". Only link text that is a single .md filename changes.
    """
    if open_pos + 2 >= len(children):
        return
    text_tok, close_tok = children[open_pos + 1], children[open_pos + 2]
    if close_tok.type != "link_close" or text_tok.type not in ("text", "code_inline"):
        return
    if not text_tok.content.strip().endswith(".md"):
        return
    title = SITE_PAGE_TITLES.get(site_href.partition("#")[0])
    if title:
        text_tok.type = "text"
        text_tok.tag = ""
        text_tok.markup = ""
        text_tok.content = title


def _extract_inline_plain_text(inline_token) -> str:
    parts: list[str] = []
    for child in inline_token.children or []:
        if child.type in ("text", "code_inline"):
            parts.append(child.content)
        elif child.type in ("softbreak", "hardbreak"):
            parts.append(" ")
    return "".join(parts)


def render_markdown_doc(
    markdown_text: str,
    source_rel: str,
    *,
    repo_url: str,
    tag: str,
    tool_dir: Path | None = None,
) -> RenderedDoc:
    """Render a tool repository Markdown document with heading anchors and rewritten links."""
    site_path = DOC_PAGE_MAP[source_rel]
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    tokens = md.parse(markdown_text)

    seen_slugs: dict[str, int] = {}
    heading_ids: set[str] = set()
    headings: list[HeadingInfo] = []
    internal_links: list[str] = []
    heading_meta: dict[int, HeadingInfo] = {}
    page_title = source_rel

    is_changelog = source_rel == "CHANGELOG.md"

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.type == "heading_open":
            level = int(tok.tag[1:])
            inline_tok = tokens[idx + 1]
            # Process shortcodes inside heading text first
            for child in inline_tok.children or []:
                if child.type == "text":
                    child.content = replace_shortcodes_outside_code(child.content, source_rel)
            plain = _extract_inline_plain_text(inline_tok).strip()
            slug = github_slug(plain, seen_slugs)
            short_anchor: str | None = None
            if is_changelog and level == 2:
                m = CHANGELOG_INLINE_RE.match(plain)
                if m:
                    candidate = f"v{m.group(1)}"
                    if candidate in heading_ids:
                        raise BuildError(f"Duplicate short anchor {candidate!r} in {source_rel}")
                    short_anchor = candidate
                    heading_ids.add(candidate)

            if slug in heading_ids:
                raise BuildError(f"Duplicate heading slug {slug!r} in {source_rel}")
            heading_ids.add(slug)
            tok.attrSet("id", slug)
            info = HeadingInfo(level=level, slug=slug, text=plain, short_anchor=short_anchor)
            heading_meta[idx] = info
            headings.append(info)
            if level == 1 and page_title == source_rel:
                page_title = plain

        elif tok.type == "inline" and tok.children:
            children = tok.children
            for pos, child in enumerate(children):
                if child.type == "text":
                    child.content = replace_shortcodes_outside_code(child.content, source_rel)
                elif child.type == "link_open":
                    raw_href = dict(child.attrs or {}).get("href", "")
                    new_href, is_internal = rewrite_doc_link(
                        raw_href, source_rel, repo_url, tag, tool_dir
                    )
                    child.attrSet("href", new_href)
                    if is_internal:
                        internal_links.append(new_href)
                        _retitle_filename_link(children, pos, new_href)
        idx += 1

    orig_heading_open = md.renderer.rules.get("heading_open")
    orig_heading_close = md.renderer.rules.get("heading_close")

    def render_heading_open(tokens_seq, i, options, env):
        out = (
            orig_heading_open(tokens_seq, i, options, env)
            if orig_heading_open
            else md.renderer.renderToken(tokens_seq, i, options, env)
        )
        info = heading_meta.get(i)
        if info and info.short_anchor:
            out += f'<span id="{html.escape(info.short_anchor, quote=True)}" class="short-anchor"></span>'
        return out

    def render_heading_close(tokens_seq, i, options, env):
        # Find matching heading_open
        open_idx = i - 2
        while open_idx >= 0 and tokens_seq[open_idx].type != "heading_open":
            open_idx -= 1
        info = heading_meta.get(open_idx)
        anchor = ""
        if info:
            esc_slug = html.escape(info.slug, quote=True)
            anchor = f' <a class="heading-anchor" href="#{esc_slug}" aria-label="Link to section">#</a>'
        close_html = (
            orig_heading_close(tokens_seq, i, options, env)
            if orig_heading_close
            else md.renderer.renderToken(tokens_seq, i, options, env)
        )
        return anchor + close_html

    def render_fence(tokens_seq, i, options, env):
        token = tokens_seq[i]
        info_str = (token.info or "").strip()
        lang = info_str.split()[0].lower() if info_str else ""
        lang_attr = f' class="language-{html.escape(lang, quote=True)}"' if lang else ""
        body_html = highlight_code_block(token.content, lang)
        return f'<pre tabindex="0"><code{lang_attr}>{body_html}</code></pre>\n'

    def render_code_block(tokens_seq, i, options, env):
        token = tokens_seq[i]
        body_html = highlight_code_block(token.content, "")
        return f'<pre tabindex="0"><code>{body_html}</code></pre>\n'

    def render_table_open(tokens_seq, i, options, env):
        return '<div class="table-scroll" tabindex="0"><table>\n'

    def render_table_close(tokens_seq, i, options, env):
        return "</table></div>\n"

    md.renderer.rules["heading_open"] = render_heading_open
    md.renderer.rules["heading_close"] = render_heading_close
    md.renderer.rules["fence"] = render_fence
    md.renderer.rules["code_block"] = render_code_block
    md.renderer.rules["table_open"] = render_table_open
    md.renderer.rules["table_close"] = render_table_close

    rendered_html = md.renderer.render(tokens, md.options, {})
    return RenderedDoc(
        source_rel=source_rel,
        site_path=site_path,
        title=page_title,
        html=rendered_html,
        heading_ids=heading_ids,
        headings=headings,
        internal_links=internal_links,
    )


def render_all_tool_docs(root: Path, config: dict) -> dict[str, RenderedDoc]:
    """Render all configured tool Markdown documents and validate cross-doc internal anchors."""
    tool_dir = root / "tool"
    repo_url = config["tool"]["repo_url"]
    tag = config["tool"]["tag"]
    rendered_by_path: dict[str, RenderedDoc] = {}

    for rel_src, site_path in DOC_PAGE_MAP.items():
        src_file = tool_dir / rel_src
        if not src_file.is_file():
            raise BuildError(f"Missing tool doc source: {src_file}")
        text = src_file.read_text(encoding="utf-8")
        if rel_src == "CHANGELOG.md":
            text = EMPTY_UNRELEASED_RE.sub("", text)
        doc = render_markdown_doc(
            text,
            rel_src,
            repo_url=repo_url,
            tag=tag,
            tool_dir=tool_dir,
        )
        rendered_by_path[site_path] = doc

    for site_path, doc in rendered_by_path.items():
        for href in doc.internal_links:
            target_path, sep, frag = href.partition("#")
            target_site = target_path if target_path else site_path
            target_doc = rendered_by_path.get(target_site)
            if target_doc is None:
                raise BuildError(f"Internal link target {href!r} in {doc.source_rel} has no rendered page")
            if sep and frag not in target_doc.heading_ids:
                raise BuildError(
                    f"Broken anchor {href!r} in {doc.source_rel}: #{frag} not in {target_doc.source_rel}"
                )

    return rendered_by_path


def load_tool_parser(tool_dir: Path):
    """Import credactor.cli.build_parser() from tool_dir without writing bytecode."""
    cli_file = tool_dir / "credactor" / "cli.py"
    if not cli_file.is_file():
        raise BuildError(f"Missing CLI module: {cli_file}")

    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    tool_str = str(tool_dir.resolve())
    saved_modules = {
        k: sys.modules.pop(k)
        for k in list(sys.modules)
        if k == "credactor" or k.startswith("credactor.")
    }
    sys.path.insert(0, tool_str)
    try:
        cli_mod = importlib.import_module("credactor.cli")
        return cli_mod.build_parser()
    finally:
        if sys.path and sys.path[0] == tool_str:
            sys.path.pop(0)
        for k in list(sys.modules):
            if k == "credactor" or k.startswith("credactor."):
                sys.modules.pop(k, None)
        sys.modules.update(saved_modules)
        sys.dont_write_bytecode = prev_dont_write


def extract_manual_table_options(manual_path: Path) -> set[str]:
    """Parse Flag quick reference table in docs/manual.md and return option strings."""
    if not manual_path.is_file():
        raise BuildError(f"Missing manual file: {manual_path}")
    text = manual_path.read_text(encoding="utf-8")
    lines = text.splitlines()

    in_section = False
    table_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not in_section:
            if stripped == "## Flag quick reference":
                in_section = True
            continue
        if stripped.startswith("## ") or stripped == "---":
            if table_lines:
                break
            continue
        if stripped.startswith("|"):
            table_lines.append(stripped)

    if len(table_lines) < 3:
        raise BuildError(f"Flag quick reference table not found in {manual_path}")

    options: set[str] = set()
    for row in table_lines[2:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        if not cells:
            continue
        flag_col = cells[0]
        for raw_item in flag_col.split(","):
            cleaned = raw_item.strip().strip("`").strip()
            if not cleaned:
                continue
            flag_name = cleaned.split()[0]
            if flag_name.startswith("-"):
                options.add(flag_name)
    if not options:
        raise BuildError(f"No options parsed from Flag quick reference table in {manual_path}")
    return options


def extract_parser_flags(tool_dir: Path, manual_heading_ids: set[str] | None = None) -> tuple[list[FlagEntry], set[str]]:
    """Extract flags from build_parser() and cross-check against docs/manual.md."""
    parser = load_tool_parser(tool_dir)
    entries: list[FlagEntry] = []
    parser_options: set[str] = set()

    for group in parser._action_groups:
        group_actions = [a for a in group._group_actions if getattr(a, "option_strings", None)]
        if not group_actions:
            continue
        group_title = group.title or "options"
        for action in group_actions:
            opts = tuple(action.option_strings)
            parser_options.update(opts)
            long_opts = [o for o in opts if o.startswith("--")]
            if not long_opts:
                raise BuildError(f"Parser option has no long form: {opts}")
            anchor = long_opts[0][2:]

            metavar: str | None = None
            if action.metavar is not None:
                metavar = action.metavar if isinstance(action.metavar, str) else " ".join(action.metavar)

            choices = tuple(str(c) for c in action.choices) if action.choices is not None else None
            default_str: str | None = None
            # A boolean default only restates that a switch is off; leave it out.
            if (
                action.default is not None
                and not isinstance(action.default, bool)
                and action.default != argparse.SUPPRESS
            ):
                default_str = str(action.default)

            manual_href = FLAG_MANUAL_ANCHORS.get(
                anchor,
                GROUP_MANUAL_ANCHORS.get(group_title, "/docs/manual/#flag-quick-reference"),
            )
            if manual_heading_ids is not None:
                _, _, frag = manual_href.partition("#")
                if frag and frag not in manual_heading_ids:
                    raise BuildError(f"Flag {anchor!r} references missing manual anchor #{frag}")

            entries.append(
                FlagEntry(
                    group=group_title,
                    anchor=anchor,
                    option_strings=opts,
                    metavar=metavar,
                    choices=choices,
                    default=default_str,
                    help_text=(action.help or "").strip(),
                    manual_href=manual_href,
                )
            )

    manual_options = extract_manual_table_options(tool_dir / "docs" / "manual.md")
    only_in_parser = sorted(parser_options - manual_options)
    only_in_manual = sorted(manual_options - parser_options)
    if only_in_parser or only_in_manual:
        raise BuildError(
            "Parser/manual flag mismatch: "
            f"only_in_parser={only_in_parser}, only_in_manual={only_in_manual}"
        )

    return entries, parser_options


def render_flags_index_html(flags: list[FlagEntry], manual_headings: dict[str, str] | None = None) -> str:
    """Render HTML fragment for /docs/flags/ grouped by parser argument group.

    manual_headings maps manual heading slugs to their text, so each manual
    link can name the section it points to.
    """
    manual_headings = manual_headings or {}
    groups: list[tuple[str, list[FlagEntry]]] = []
    by_group: dict[str, list[FlagEntry]] = {}
    for flag in flags:
        if flag.group not in by_group:
            by_group[flag.group] = []
            groups.append((flag.group, by_group[flag.group]))
        by_group[flag.group].append(flag)

    seen_slugs: dict[str, int] = {}
    parts: list[str] = [
        '<h1 id="flag-index">Flag index <a class="heading-anchor" href="#flag-index" aria-label="Link to section">#</a></h1>'
    ]
    for group_title, items in groups:
        group_name = group_display_name(group_title)
        group_slug = github_slug(group_name, seen_slugs)
        parts.append(
            f'<h2 id="{html.escape(group_slug, quote=True)}">{html.escape(group_name)} '
            f'<a class="heading-anchor" href="#{html.escape(group_slug, quote=True)}" aria-label="Link to section">#</a></h2>'
        )
        parts.append('<dl class="flag-list">')
        for item in items:
            opt_labels = []
            for opt in item.option_strings:
                label = f"{opt} {item.metavar}" if (item.metavar and opt.startswith("--")) else opt
                opt_labels.append(f"<code>{html.escape(label)}</code>")
            anchor = html.escape(item.anchor, quote=True)
            parts.append(
                f'<dt id="{anchor}">{" / ".join(opt_labels)} '
                f'<a class="heading-anchor" href="#{anchor}" aria-label="Link to flag">#</a></dt>'
            )
            meta_bits: list[str] = []
            if item.choices:
                meta_bits.append("Choices: " + ", ".join(f"<code>{html.escape(c)}</code>" for c in item.choices))
            if item.default is not None:
                meta_bits.append(f"Default: <code>{html.escape(item.default)}</code>")
            _, _, frag = item.manual_href.partition("#")
            section = manual_headings.get(frag, "Flag quick reference")
            meta_bits.append(
                f'<a href="{html.escape(item.manual_href, quote=True)}">Manual: {html.escape(section)}</a>'
            )
            parts.append(f"<dd><p>{html.escape(item.help_text)}</p><p class=\"flag-meta\">{' · '.join(meta_bits)}</p></dd>")
        parts.append("</dl>")
    return "\n".join(parts)


DOC_ORDER: tuple[tuple[str, str], ...] = (
    ("/docs/setup/", "Setup and configuration"),
    ("/docs/manual/", "Manual"),
    ("/docs/flags/", "Flag index"),
    ("/docs/ci/", "CI integration"),
    ("/docs/examples/", "Examples"),
    ("/docs/security-model/", "Security model"),
    ("/docs/disclaimer/", "Disclaimer"),
    ("/docs/contributing/", "Contributing"),
)


SITE_PAGE_TITLES: dict[str, str] = {
    **dict(DOC_ORDER),
    "/security/": "Security policy",
    "/changelog/": "Changelog",
}


def _load_template(root: Path, name: str) -> string.Template:
    path = root / "templates" / name
    if not path.is_file():
        raise BuildError(f"Missing template: {path}")
    return string.Template(path.read_text(encoding="utf-8"))


def _hash_and_copy_asset(
    src: Path, dest_dir: Path, url_prefix: str, *, replacements: dict[str, str] | None = None
) -> tuple[str, str]:
    """Copy asset with content hash in filename and return (public_url_path, sha384_sri)."""
    if not src.is_file():
        raise BuildError(f"Missing static asset: {src}")
    raw = src.read_bytes()
    for placeholder, value in (replacements or {}).items():
        raw = raw.replace(placeholder.encode("ascii"), value.encode("ascii"))
    short_hash = hashlib.sha256(raw).hexdigest()[:8]
    sri = "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")
    hashed_name = f"{src.stem}.{short_hash}{src.suffix}"
    dest_dir.mkdir(parents=True, exist_ok=True)
    (dest_dir / hashed_name).write_bytes(raw)
    return f"{url_prefix}/{hashed_name}", sri


def _write_page(out_dir: Path, route: str, full_html: str) -> None:
    if route == "/404.html":
        dest = out_dir / "404.html"
    else:
        rel = route.strip("/")
        dest = (out_dir / rel / "index.html") if rel else (out_dir / "index.html")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(full_html, encoding="utf-8")


def _render_toc(headings: list[HeadingInfo], *, levels: tuple[int, ...] = (2, 3)) -> str:
    items = [h for h in headings if h.level in levels]
    if not items:
        return ""
    lines = ["<ul class=\"toc-list\">"]
    for h in items:
        cls = "toc-sub" if h.level == 3 else "toc-top"
        lines.append(
            f'<li class="{cls}"><a href="#{html.escape(h.slug, quote=True)}">'
            f"{html.escape(h.text)}</a></li>"
        )
    lines.append("</ul>")
    return "\n".join(lines)


def _render_pager(route: str) -> str:
    routes = [r for r, _ in DOC_ORDER]
    if route not in routes:
        return ""
    idx = routes.index(route)
    links: list[str] = []
    if idx > 0:
        prev_r, prev_t = DOC_ORDER[idx - 1]
        links.append(f'<a class="pager-prev" href="{prev_r}">Previous: {html.escape(prev_t)}</a>')
    if idx + 1 < len(DOC_ORDER):
        next_r, next_t = DOC_ORDER[idx + 1]
        links.append(f'<a class="pager-next" href="{next_r}">Next: {html.escape(next_t)}</a>')
    return "\n".join(links)


def _render_flags_toc(flags: list[FlagEntry]) -> str:
    seen_groups: list[str] = []
    for f in flags:
        if f.group not in seen_groups:
            seen_groups.append(f.group)
    seen_slugs: dict[str, int] = {}
    items: list[HeadingInfo] = []
    for title in seen_groups:
        name = group_display_name(title)
        items.append(HeadingInfo(level=2, slug=github_slug(name, seen_slugs), text=name))
    return _render_toc(items)


MODULE_DESCRIPTIONS: dict[str, str] = {
    "__init__.py": "Package version and public Finding export",
    "__main__.py": "CLI entry point for python -m credactor",
    "_log.py": "Verbose logger setup writing to stderr",
    "cli.py": "Argument parser, scan flow and exit code handling",
    "config.py": ".credactor.toml discovery, parsing and validation",
    "gitignore.py": ".gitignore pattern loading and path matching",
    "ingest.py": "Gitleaks JSON, Betterleaks JSON and TruffleHog NDJSON report ingestion",
    "literals.py": "String literals that an environment lookup can replace, per language",
    "masking.py": "Partial masks for --replace-with mask",
    "patterns.py": "Provider regexes, credential variable patterns and safe-value lists",
    "quoted.py": "Name and value pairs inside quoted text",
    "redactor.py": "Atomic temp-file rewrites, mode 0600 backups and replacement formatting",
    "report.py": "Masked text, JSON and SARIF 2.1.0 report formatting",
    "scanner.py": "Secret detection in lines, multi-line strings and PEM/PGP blocks",
    "shell.py": "Open quotes, groups and heredocs in shell scripts",
    "suppressions.py": "Inline ignore comments and .credactorignore matching",
    "types.py": "Shared Finding dictionary definition",
    "utils.py": "Entropy calculation, file encoding detection and masking of reported values",
    "walker.py": "Directory traversal, git-staged collection and commit-history scanning",
}


def _render_modules_table(root: Path, repo_url: str, tag: str) -> tuple[str, int, int]:
    """Count non-blank lines (comments included) across tool/credactor/*.py and render table."""
    pkg_dir = root / "tool" / "credactor"
    rows: list[str] = []
    total_lines = 0
    module_files = sorted(pkg_dir.glob("*.py"))
    for py_path in module_files:
        count = sum(1 for ln in py_path.read_text(encoding="utf-8").splitlines() if ln.strip())
        total_lines += count
        desc = MODULE_DESCRIPTIONS.get(py_path.name, "")
        if not desc:
            raise BuildError(f"No MODULE_DESCRIPTIONS entry for credactor/{py_path.name}")
        blob = f"{repo_url.rstrip('/')}/blob/{tag}/credactor/{py_path.name}"
        rows.append(
            "<tr>"
            f"<td><a href=\"{html.escape(blob, quote=True)}\"><code>credactor/{html.escape(py_path.name)}</code></a></td>"
            f'<td class="tabular">{count}</td>'
            f"<td>{html.escape(desc)}</td>"
            "</tr>"
        )
    table_html = (
        '<div class="table-scroll" tabindex="0" role="region" aria-label="Package module line counts">'
        '<table class="lang-table"><thead><tr>'
        '<th scope="col">Module</th><th scope="col">Lines</th><th scope="col">Purpose</th>'
        "</tr></thead><tbody>\n"
        + "\n".join(rows)
        + f'\n<tr><td><strong>Total ({len(module_files)} modules)</strong></td><td class="tabular"><strong>{total_lines}</strong></td><td>Non-blank lines, comments included</td></tr>'
        + "\n</tbody></table></div>"
    )
    return table_html, len(module_files), total_lines


def _render_licenses_html(root: Path) -> str:
    lock_path = root / "vendor" / "VENDOR.lock"
    if not lock_path.is_file():
        raise BuildError(f"Missing {lock_path}")
    lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    rows: list[str] = []
    for entry in lock_doc.get("files", []):
        rows.append(
            "<tr>"
            f"<td><code>/vendor/{html.escape(entry['path'])}</code></td>"
            f"<td>{html.escape(entry['project'])}</td>"
            f"<td>{html.escape(entry['license'])}</td>"
            f"<td><a href=\"{html.escape(entry['source_url'], quote=True)}\">Source</a></td>"
            f"<td><code>{html.escape(entry['sha256'][:16])}</code></td>"
            "</tr>"
        )
    fonts_dir = root / "static" / "fonts"
    if fonts_dir.is_dir():
        for font_file in sorted(fonts_dir.iterdir()):
            if font_file.suffix in (".woff2", ".txt", ".md"):
                is_serif = font_file.name.startswith("SourceSerif4")
                project = "Source Serif 4" if is_serif else "Commit Mono"
                lic_file = "SourceSerif4-OFL.md" if is_serif else "CommitMono-OFL.txt"
                rows.append(
                    "<tr>"
                    f"<td><code>/static/fonts/{html.escape(font_file.name)}</code></td>"
                    f"<td>{project}</td>"
                    "<td>SIL OFL 1.1</td>"
                    f"<td><a href=\"/static/fonts/{lic_file}\">Licence text</a></td>"
                    f"<td><code>{html.escape(hashlib.sha256(font_file.read_bytes()).hexdigest()[:16])}</code></td>"
                    "</tr>"
                )
    return (
        '<div class="table-scroll"><table class="lang-table"><thead><tr>'
        "<th>Path</th><th>Project</th><th>Licence</th><th>Origin</th><th>SHA-256 (prefix)</th>"
        "</tr></thead><tbody>\n"
        + "\n".join(rows)
        + "\n</tbody></table></div>"
    )


def build_security_txt(config: dict, today: datetime.date | None = None) -> str:
    """Generate RFC 9116 /.well-known/security.txt contents."""
    ref_day = today or datetime.datetime.now(datetime.timezone.utc).date()
    expires = ref_day + datetime.timedelta(days=365)
    expires_iso = f"{expires.isoformat()}T00:00:00Z"
    site_url = config["site"]["url"].rstrip("/")
    tool_cfg = config["tool"]
    repo_url = tool_cfg["repo_url"].rstrip("/")
    lines = [
        f"Contact: {tool_cfg['advisories_url']}",
        f"Contact: mailto:{tool_cfg['security_email']}",
        f"Expires: {expires_iso}",
        "Preferred-Languages: en",
        f"Canonical: {site_url}/.well-known/security.txt",
        f"Policy: {repo_url}/blob/main/SECURITY.md",
    ]
    return "\n".join(lines) + "\n"


def _write_sitemap_and_robots(out_dir: Path, site_url: str, routes: list[str]) -> None:
    base = site_url.rstrip("/")
    url_entries = [
        f"  <url><loc>{html.escape(base + r)}</loc></url>"
        for r in sorted(routes)
        if r != "/404.html"
    ]
    sitemap = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "\n".join(url_entries)
        + "\n</urlset>\n"
    )
    (out_dir / "sitemap.xml").write_text(sitemap, encoding="utf-8")
    robots = f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n"
    (out_dir / "robots.txt").write_text(robots, encoding="utf-8")


CSS_BUDGET_BYTES = 20 * 1024

# /try/ shows text that comes from the user's files. On top of the header CSP,
# this makes the browser reject any HTML or script string written into the
# page, drops WebAssembly compilation from the page itself (only the worker
# runs Wasm), and allows script URLs only through try.js's "credactor-worker"
# policy. A meta CSP covers the page alone, so the worker is unaffected.
TRY_PAGE_CSP_META = (
    '  <meta http-equiv="Content-Security-Policy" '
    "content=\"script-src 'self'; require-trusted-types-for 'script'; trusted-types credactor-worker\">\n"
)
JS_BUDGET_BYTES = 10 * 1024
HOME_FIRST_LOAD_BUDGET_BYTES = 200 * 1024

_RESOURCE_LINK_RELS = {
    "stylesheet",
    "icon",
    "shortcut",
    "preload",
    "modulepreload",
    "prefetch",
    "manifest",
    "apple-touch-icon",
}

_CSS_URL_RE = re.compile(r"""url\(\s*['"]?([^'")\s]+)['"]?\s*\)""", re.I)
_CSS_IMPORT_RE = re.compile(r"""@import\s+(?:url\(\s*)?['"]([^'"]+)['"]""", re.I)
_JS_NETWORK_RE = re.compile(
    r"""(?:fetch|importScripts|new\s+Worker)\(\s*['"`]((?:https?:)?//[^'"`]+)['"`]|"""
    r"""\bimport\s+(?:[^'"`]*?\s+from\s+)?['"`]((?:https?:)?//[^'"`]+)['"`]""",
    re.I,
)


def _route_for_html_file(out_dir: Path, html_path: Path) -> str:
    rel = html_path.relative_to(out_dir).as_posix()
    if rel == "index.html":
        return "/"
    if rel == "404.html":
        return "/404.html"
    if rel.endswith("/index.html"):
        return "/" + rel[: -len("index.html")]
    return "/" + rel


def _is_external_url(url: str) -> bool:
    return url.startswith(("http://", "https://", "//"))


def _url_host(url: str) -> str:
    parsed = urllib.parse.urlsplit("https:" + url if url.startswith("//") else url)
    return (parsed.hostname or "").lower()


class _DistHTMLAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.title_parts: list[str] = []
        self.in_title = False
        self.h1_count = 0
        self.has_meta_description = False
        self.has_canonical = False
        self.canonical_hrefs: list[str] = []
        self.internal_hrefs: list[tuple[str, str]] = []
        self.resource_urls: list[tuple[str, str]] = []
        self.csp_violations: list[str] = []
        self.in_script = False
        self.script_has_src = False
        self.script_body_parts: list[str] = []
        self.code_depth = 0
        self.pre_depth = 0
        self.code_blocks: list[str] = []
        self.current_code: list[str] = []
        self.visible_text_parts: list[str] = []
        self.skip_visible_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if "id" in attr_map and attr_map["id"]:
            self.ids.append(attr_map["id"])

        for k in attr_map:
            if k.startswith("on"):
                self.csp_violations.append(f"inline event attribute {k!r} on <{t}>")
            if k == "style":
                self.csp_violations.append(f"inline style attribute on <{t}>")

        for k in ("href", "src", "action", "data"):
            val = attr_map.get(k, "").strip()
            if val.lower().startswith("javascript:"):
                self.csp_violations.append(f"javascript: URL in {k} on <{t}>")

        if t == "title":
            self.in_title = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "meta" and attr_map.get("name", "").lower() == "description":
            if attr_map.get("content", "").strip():
                self.has_meta_description = True
        elif t == "link":
            rels = set(attr_map.get("rel", "").lower().split())
            href = attr_map.get("href", "").strip()
            if "canonical" in rels and href:
                self.has_canonical = True
                self.canonical_hrefs.append(href)
            if rels & _RESOURCE_LINK_RELS and href:
                self.resource_urls.append((t, href))
                if not _is_external_url(href):
                    self.internal_hrefs.append((t, href))
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href and not _is_external_url(href) and not href.startswith(("mailto:", "tel:", "javascript:")):
                self.internal_hrefs.append((t, href))
        elif t == "script":
            self.in_script = True
            self.script_body_parts = []
            src = attr_map.get("src", "").strip()
            self.script_has_src = bool(src)
            if not self.script_has_src:
                self.csp_violations.append("inline <script> without src")
            else:
                self.resource_urls.append((t, src))
                if not _is_external_url(src):
                    self.internal_hrefs.append((t, src))
        elif t in ("img", "video", "audio", "source", "iframe", "embed"):
            src = attr_map.get("src", "").strip()
            if src:
                self.resource_urls.append((t, src))
                if not _is_external_url(src):
                    self.internal_hrefs.append((t, src))
            srcset = attr_map.get("srcset", "").strip()
            if srcset:
                for cand in srcset.split(","):
                    part = cand.strip().split()[0]
                    if part:
                        self.resource_urls.append((t, part))
        elif t == "object":
            data_url = attr_map.get("data", "").strip()
            if data_url:
                self.resource_urls.append((t, data_url))

        if t == "pre":
            self.pre_depth += 1
        elif t == "code":
            if self.code_depth == 0:
                self.current_code = []
            self.code_depth += 1

        if t in ("script", "style"):
            self.skip_visible_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "script":
            if self.script_has_src and "".join(self.script_body_parts).strip():
                self.csp_violations.append("<script src=...> contains inline body")
            self.in_script = False
            self.script_has_src = False
        elif t == "code" and self.code_depth > 0:
            self.code_depth -= 1
            if self.code_depth == 0:
                text = "".join(self.current_code)
                if text.strip():
                    self.code_blocks.append(text)
                self.current_code = []
        elif t == "pre" and self.pre_depth > 0:
            self.pre_depth -= 1

        if t in ("script", "style") and self.skip_visible_depth > 0:
            self.skip_visible_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self.in_script:
            self.script_body_parts.append(data)
        if self.code_depth > 0:
            self.current_code.append(data)
        if self.skip_visible_depth == 0:
            self.visible_text_parts.append(data)


def _resolve_dist_target(out_dir: Path, current_route: str, href: str) -> tuple[Path | None, str]:
    """Resolve an internal href from current_route to a file in out_dir and optional fragment."""
    no_query = href.split("?", 1)[0]
    path_part, sep, frag = no_query.partition("#")
    fragment = frag if sep else ""

    if not path_part:
        target_route = current_route
    elif path_part.startswith("/"):
        target_route = path_part
    else:
        base = current_route if current_route.endswith("/") else posixpath.dirname(current_route)
        target_route = posixpath.normpath(posixpath.join(base, path_part))
        if not target_route.startswith("/"):
            target_route = "/" + target_route
        if path_part.endswith("/") and not target_route.endswith("/"):
            target_route += "/"

    rel = target_route.lstrip("/")
    if not rel:
        candidate = out_dir / "index.html"
        return (candidate if candidate.is_file() else None), fragment

    direct = out_dir / rel
    if direct.is_file():
        return direct, fragment
    idx = out_dir / rel / "index.html"
    if idx.is_file():
        return idx, fragment
    return None, fragment


def _split_shell_segments(code_text: str) -> list[str]:
    joined = code_text.replace("\\\r\n", " ").replace("\\\n", " ")
    segments: list[str] = []
    for line in joined.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("$ ", "> ")):
            stripped = stripped[2:].strip()
        for piece in re.split(r"\s*(?:&&|\|\||;|\|)\s*", stripped):
            piece = piece.strip()
            if piece and not piece.startswith("#"):
                segments.append(piece)
    return segments


def _extract_credactor_flags_from_command(cmd_line: str) -> list[str]:
    """Return all option flags if cmd_line invokes credactor, else empty list."""
    try:
        tokens = shlex.split(cmd_line, comments=True)
    except ValueError:
        tokens = cmd_line.split("#", 1)[0].split()
    while tokens and "=" in tokens[0] and not tokens[0].startswith("-"):
        tokens.pop(0)
    if not tokens:
        return []

    rest: list[str] | None = None
    exe = Path(tokens[0]).name
    if exe == "credactor":
        rest = tokens[1:]
    elif len(tokens) >= 3 and exe in ("python", "python3") and tokens[1] == "-m" and tokens[2] == "credactor":
        rest = tokens[3:]
    elif len(tokens) >= 2 and exe == "uvx" and tokens[1] == "credactor":
        rest = tokens[2:]

    if rest is None:
        return []

    flags: list[str] = []
    for tok in rest:
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            continue
        if tok.startswith("--"):
            flags.append(tok.split("=", 1)[0])
        elif len(tok) == 2:
            flags.append(tok)
        elif tok[1:].isalpha():
            for ch in tok[1:]:
                flags.append(f"-{ch}")
    return flags


def check_font_glyphs(
    out_dir: Path,
    font_cmap_reader=None,
    *,
    root: Path | None = None,
) -> None:
    """Verify every visible code point on the site is covered by self-hosted font cmaps when fonts exist."""
    fonts_dir = out_dir / "static" / "fonts"
    if not fonts_dir.is_dir():
        return
    woff2_files = sorted(fonts_dir.glob("*.woff2"))
    if not woff2_files:
        return

    covered: set[int] = set()
    for wf in woff2_files:
        if font_cmap_reader is not None:
            covered.update(font_cmap_reader(wf))
            continue
        cp_file = wf.with_suffix(".codepoints")
        if not cp_file.is_file() and root is not None:
            alt_cp = root / "static" / "fonts" / cp_file.name
            if alt_cp.is_file():
                cp_file = alt_cp
        if cp_file.is_file():
            for item in cp_file.read_text(encoding="utf-8").split():
                covered.add(int(item, 16))
        else:
            try:
                from fontTools.ttLib import TTFont  # type: ignore
            except ImportError as exc:
                raise BuildError(
                    f"Font file {wf.name} exists without sidecar {cp_file.name}"
                ) from exc
            with TTFont(wf) as font:
                for table in font["cmap"].tables:
                    if table.isUnicode():
                        covered.update(table.cmap.keys())

    for html_path in sorted(out_dir.rglob("*.html")):
        auditor = _DistHTMLAuditor()
        auditor.feed(html_path.read_text(encoding="utf-8"))
        auditor.close()
        text = "".join(auditor.visible_text_parts)
        missing = sorted({ch for ch in text if not ch.isspace() and ord(ch) not in covered})
        if missing:
            sample = "".join(missing[:10])
            rel = html_path.relative_to(out_dir).as_posix()
            raise BuildError(f"Font glyph coverage missing {len(missing)} char(s) in {rel}: {sample!r}")


def _measure_page_first_load_bytes(
    out_dir: Path,
    route: str,
    html_path: Path,
    auditor: _DistHTMLAuditor,
) -> int:
    """Return total byte size of html_path plus its directly loaded local assets and fonts."""
    total = html_path.stat().st_size
    counted_assets: set[Path] = set()
    for _, res_url in auditor.resource_urls:
        if not _is_external_url(res_url):
            resolved, _ = _resolve_dist_target(out_dir, route, res_url)
            if resolved is not None and resolved not in counted_assets:
                counted_assets.add(resolved)
                total += resolved.stat().st_size
    fonts_dir = out_dir / "static" / "fonts"
    if fonts_dir.is_dir():
        for wf in fonts_dir.glob("*.woff2"):
            if wf not in counted_assets:
                counted_assets.add(wf)
                total += wf.stat().st_size
    return total


def _read_vendor_lock(root: Path, config: dict) -> dict[str, object]:
    """Read Pyodide, CPython, and wheel metadata from vendor/VENDOR.lock."""
    lock_path = root / "vendor" / "VENDOR.lock"
    if not lock_path.is_file():
        raise BuildError(f"Missing {lock_path}")
    lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    pyodide_info = lock_doc.get("pyodide", {})
    pyodide_version = str(pyodide_info.get("version", ""))
    cpython_version = str(pyodide_info.get("cpython_version", ""))
    expected_pyodide = str(config.get("playground", {}).get("pyodide_version", ""))
    if expected_pyodide and pyodide_version != expected_pyodide:
        raise BuildError(
            f"site.toml pyodide_version {expected_pyodide!r} disagrees with VENDOR.lock {pyodide_version!r}"
        )
    runtime_bytes = 0
    for entry in lock_doc.get("files", []):
        rel_path = str(entry.get("path", ""))
        if rel_path.endswith(("LICENSE", "CPYTHON-LICENSE")):
            continue
        runtime_bytes += int(entry.get("size", 0))
    uncompressed_mb = max(1, round(runtime_bytes / 1_000_000))
    configured_mb = config.get("playground", {}).get("download_mb")
    if configured_mb is not None:
        if (
            not isinstance(configured_mb, int)
            or isinstance(configured_mb, bool)
            or not (1 <= configured_mb <= uncompressed_mb)
        ):
            raise BuildError(
                f"site.toml playground.download_mb must be an integer between 1 and {uncompressed_mb}, got {configured_mb!r}"
            )
        download_mb = configured_mb
    else:
        download_mb = uncompressed_mb
    return {
        "pyodide_version": pyodide_version,
        "cpython_version": cpython_version,
        "wheel_sha256": str(lock_doc.get("credactor_wheel", {}).get("sha256", "")),
        "playground_download_mb": download_mb,
    }


def _emit_playground_samples_manifest(samples_dir: Path, out_dir: Path) -> None:
    """Write samples/manifest.json for the browser playground without embedding samples inline."""
    if not samples_dir.is_dir():
        raise BuildError(f"Missing samples directory: {samples_dir}")
    preferred_order = ("config.py", "settings.yaml", ".env.production", "README.txt", ".credactorignore")
    available = {p.name: p for p in samples_dir.iterdir() if p.is_file() and p.name != ".gitkeep"}
    ordered_names = [name for name in preferred_order if name in available]
    for name in sorted(available):
        if name not in ordered_names:
            ordered_names.append(name)
    files_payload = [
        {"path": name, "content": available[name].read_text(encoding="utf-8")}
        for name in ordered_names
    ]
    manifest_dir = out_dir / "samples"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    (manifest_dir / "manifest.json").write_text(
        json.dumps({"files": files_payload}, indent=2) + "\n",
        encoding="utf-8",
    )


def run_build_checks(
    root: Path,
    out_dir: Path,
    config: dict,
    parser_options: set[str],
    *,
    font_cmap_reader=None,
) -> None:
    """Run all build verification checks against root and built out_dir."""
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scripts import vendor

    allowed_host = _url_host(config["site"]["url"]) or "credactor.dev"

    # 1. Vendor sha256 verification against VENDOR.lock
    vendor_errors = vendor.verify_vendor_offline(root)
    if vendor_errors:
        raise BuildError("Vendor verification failed: " + "; ".join(vendor_errors))

    # 2. Audit every HTML page in out_dir
    html_files = sorted(out_dir.rglob("*.html"))
    if not html_files:
        raise BuildError(f"No HTML files generated in {out_dir}")

    audits: dict[Path, _DistHTMLAuditor] = {}
    for html_path in html_files:
        rel = html_path.relative_to(out_dir).as_posix()
        auditor = _DistHTMLAuditor()
        auditor.feed(html_path.read_text(encoding="utf-8"))
        auditor.close()
        audits[html_path] = auditor

        # Duplicate IDs
        seen_ids: set[str] = set()
        for elem_id in auditor.ids:
            if elem_id in seen_ids:
                raise BuildError(f"Duplicate id {elem_id!r} in {rel}")
            seen_ids.add(elem_id)

        # Required title, description, canonical, and single h1
        if not "".join(auditor.title_parts).strip():
            raise BuildError(f"Missing or empty <title> in {rel}")
        if not auditor.has_meta_description:
            raise BuildError(f"Missing <meta name=\"description\"> in {rel}")
        if not auditor.has_canonical:
            raise BuildError(f"Missing <link rel=\"canonical\"> in {rel}")
        for can_href in auditor.canonical_hrefs:
            if _url_host(can_href) != allowed_host:
                raise BuildError(f"Canonical URL host mismatch in {rel}: {can_href}")
        if auditor.h1_count != 1:
            raise BuildError(f"Expected 1 <h1> in {rel}, found {auditor.h1_count}")

        # CSP hygiene (inline scripts, style="", on*=, javascript:)
        if auditor.csp_violations:
            raise BuildError(f"CSP hygiene violation in {rel}: {auditor.csp_violations[0]}")

        # No third-party resource loads in HTML
        for tag_name, r_url in auditor.resource_urls:
            if _is_external_url(r_url) and _url_host(r_url) != allowed_host:
                raise BuildError(f"Third-party resource load in {rel} <{tag_name}>: {r_url}")

        # Credactor CLI flags in code blocks
        for block in auditor.code_blocks:
            for seg in _split_shell_segments(block):
                for flag in _extract_credactor_flags_from_command(seg):
                    if flag not in parser_options:
                        raise BuildError(f"Unknown credactor flag {flag!r} in {rel}: {seg}")

    # 3. Internal links and anchors resolution across dist/
    id_map: dict[Path, set[str]] = {p: set(a.ids) for p, a in audits.items()}
    for html_path, auditor in audits.items():
        rel = html_path.relative_to(out_dir).as_posix()
        route = _route_for_html_file(out_dir, html_path)
        for tag_name, href in auditor.internal_hrefs:
            target_file, frag = _resolve_dist_target(out_dir, route, href)
            if target_file is None:
                raise BuildError(f"Broken internal link in {rel} <{tag_name}>: {href}")
            if frag:
                target_ids = id_map.get(target_file)
                if target_ids is None:
                    raise BuildError(f"Anchor #{frag} targets non-HTML resource in {rel}: {href}")
                if frag not in target_ids:
                    raise BuildError(f"Broken internal anchor in {rel}: {href}")

    # 4. No third-party resource loads in CSS and JS outside vendor/
    for css_path in sorted(out_dir.rglob("*.css")):
        if "vendor/" in css_path.relative_to(out_dir).as_posix():
            continue
        css_text = css_path.read_text(encoding="utf-8")
        for pat in (_CSS_URL_RE, _CSS_IMPORT_RE):
            for match in pat.finditer(css_text):
                ref = match.group(1).strip()
                if _is_external_url(ref) and _url_host(ref) != allowed_host:
                    raise BuildError(
                        f"Third-party CSS resource load in {css_path.relative_to(out_dir).as_posix()}: {ref}"
                    )

    for js_path in sorted(out_dir.rglob("*.js")):
        rel = js_path.relative_to(out_dir).as_posix()
        if rel.startswith("vendor/"):
            continue
        js_text = js_path.read_text(encoding="utf-8")
        for match in _JS_NETWORK_RE.finditer(js_text):
            ref = (match.group(1) or match.group(2) or "").strip()
            if ref and _is_external_url(ref) and _url_host(ref) != allowed_host:
                raise BuildError(f"Third-party JS network/worker reference in {rel}: {ref}")

    # 5. Font glyph coverage (when .woff2 files are present)
    check_font_glyphs(out_dir, font_cmap_reader=font_cmap_reader, root=root)

    # 6. Asset weight budgets (CSS, non-playground JS, home page first-load total)
    css_dir = out_dir / "static" / "css"
    css_total = sum(p.stat().st_size for p in css_dir.glob("*.css")) if css_dir.is_dir() else 0
    if css_total > CSS_BUDGET_BYTES:
        raise BuildError(f"CSS uncompressed size {css_total} exceeds {CSS_BUDGET_BYTES} bytes")

    js_dir = out_dir / "static" / "js"
    js_non_try = sum(
        p.stat().st_size
        for p in (js_dir.glob("*.js") if js_dir.is_dir() else [])
        if not p.name.startswith("try.") and p.name != "try.js"
    )
    if js_non_try > JS_BUDGET_BYTES:
        raise BuildError(f"Non-playground JS size {js_non_try} exceeds {JS_BUDGET_BYTES} bytes")

    for route_check, rel_file in (("/", "index.html"), ("/try/", "try/index.html")):
        route_html = out_dir / rel_file
        route_audit = audits.get(route_html)
        if route_html.is_file() and route_audit is not None:
            page_bytes = _measure_page_first_load_bytes(out_dir, route_check, route_html, route_audit)
            if page_bytes > HOME_FIRST_LOAD_BUDGET_BYTES:
                label = "Home" if route_check == "/" else route_check
                raise BuildError(
                    f"{label} first-load weight {page_bytes} exceeds {HOME_FIRST_LOAD_BUDGET_BYTES} bytes"
                )

    if config.get("playground", {}).get("enabled", True):
        worker_out = out_dir / "try" / "worker.js"
        if not worker_out.is_file():
            raise BuildError(f"Missing built worker script: {worker_out}")
        worker_text = worker_out.read_text(encoding="utf-8")
        for placeholder in ("__PYODIDE_VERSION__", "__WHEEL_FILENAME__", "__WHEEL_SHA256__"):
            if placeholder in worker_text:
                raise BuildError(f"Unreplaced placeholder {placeholder!r} in {worker_out}")
        lock_meta = _read_vendor_lock(root, config)
        expected_sha = str(lock_meta["wheel_sha256"])
        if expected_sha and expected_sha not in worker_text:
            raise BuildError("Built try/worker.js missing VENDOR.lock wheel sha256")
        worker_url = "/try/worker.js?v=" + hashlib.sha256(worker_out.read_bytes()).hexdigest()[:8]
        try_scripts = list(js_dir.glob("try.*.js"))
        if len(try_scripts) != 1 or f'"{worker_url}"' not in try_scripts[0].read_text(encoding="utf-8"):
            raise BuildError(f"Built try.js does not load {worker_url}")
        manifest_out = out_dir / "samples" / "manifest.json"
        if not manifest_out.is_file():
            raise BuildError(f"Missing playground samples manifest: {manifest_out}")


def build_site(root: Path, out_dir: Path, *, font_cmap_reader=None) -> None:
    """Run build checks and write site output into out_dir."""
    config = load_config(root)
    info = verify_versions_and_shas(root, config)
    docs = render_all_tool_docs(root, config)
    flags, parser_options = extract_parser_flags(root / "tool", docs["/docs/manual/"].heading_ids)
    manual_headings = {h.slug: h.text for h in docs["/docs/manual/"].headings}
    flags_html = render_flags_index_html(flags, manual_headings)

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Copy headers, vendor, fonts, favicon, worker
    headers_src = root / "_headers"
    if not headers_src.is_file():
        raise BuildError(f"Missing _headers file: {headers_src}")
    shutil.copy2(headers_src, out_dir / "_headers")

    shutil.copytree(root / "vendor", out_dir / "vendor")
    fonts_src = root / "static" / "fonts"
    if fonts_src.is_dir():
        shutil.copytree(
            fonts_src,
            out_dir / "static" / "fonts",
            ignore=shutil.ignore_patterns("*.codepoints"),
        )
    (out_dir / "static").mkdir(parents=True, exist_ok=True)
    for asset_name in (
        "favicon.svg",
        "favicon-32.png",
        "favicon-96.png",
        "apple-touch-icon.png",
        "og-image.png",
    ):
        asset_src = root / "static" / asset_name
        if asset_src.is_file():
            shutil.copy2(asset_src, out_dir / "static" / asset_name)
    # Browsers and search engines ask for /favicon.ico without reading the page.
    ico_src = root / "static" / "favicon.ico"
    if ico_src.is_file():
        shutil.copy2(ico_src, out_dir / "favicon.ico")

    site_cfg = config["site"]
    tool_cfg = config["tool"]
    site_url = site_cfg["url"].rstrip("/")
    repo_url = tool_cfg["repo_url"].rstrip("/")
    playground_enabled = bool(config.get("playground", {}).get("enabled", True))
    release_dt = datetime.date.fromisoformat(info["release_date"])
    release_date_human = f"{release_dt.day} {release_dt.strftime('%b %Y')}"
    wheel_sha256 = hashlib.sha256((root / "vendor" / info["wheel"]).read_bytes()).hexdigest()
    vendor_meta = _read_vendor_lock(root, config)

    worker_src = root / "try" / "worker.js"
    worker_hash = ""
    if playground_enabled and worker_src.is_file():
        (out_dir / "try").mkdir(parents=True, exist_ok=True)
        worker_rendered = (
            worker_src.read_text(encoding="utf-8")
            .replace("__PYODIDE_VERSION__", str(vendor_meta["pyodide_version"]))
            .replace("__WHEEL_FILENAME__", info["wheel"])
            .replace("__WHEEL_SHA256__", wheel_sha256)
        )
        (out_dir / "try" / "worker.js").write_text(worker_rendered, encoding="utf-8")
        worker_hash = hashlib.sha256(worker_rendered.encode("utf-8")).hexdigest()[:8]

    css_href, css_sri = _hash_and_copy_asset(
        root / "static" / "css" / "site.css", out_dir / "static" / "css", "/static/css"
    )
    theme_js_href, theme_js_sri = _hash_and_copy_asset(
        root / "static" / "js" / "theme.js", out_dir / "static" / "js", "/static/js"
    )
    site_js_href, site_js_sri = _hash_and_copy_asset(
        root / "static" / "js" / "site.js", out_dir / "static" / "js", "/static/js"
    )
    try_extra_scripts = ""
    if playground_enabled:
        _emit_playground_samples_manifest(root / "samples", out_dir)
        try_js_src = root / "static" / "js" / "try.js"
        if try_js_src.is_file():
            try_js_href, try_js_sri = _hash_and_copy_asset(
                try_js_src,
                out_dir / "static" / "js",
                "/static/js",
                replacements={"__WORKER_HASH__": worker_hash},
            )
            try_extra_scripts = (
                f'  <script defer src="{html.escape(try_js_href, quote=True)}" '
                f'integrity="{html.escape(try_js_sri, quote=True)}"></script>'
            )

    base_tpl = _load_template(root, "base.html")
    common_ctx = {
        "version": info["version"],
        "tag": info["tag"],
        "sha": info["sha"],
        "release_date": info["release_date"],
        "release_date_human": release_date_human,
        "wheel_sha256": wheel_sha256,
        "pyodide_version": str(vendor_meta["pyodide_version"]),
        "cpython_version": str(vendor_meta["cpython_version"]),
        "playground_download_mb": str(vendor_meta["playground_download_mb"]),
        "repo_url": repo_url,
        "site_repo_url": site_cfg["repo_url"],
        "pypi_url": tool_cfg["pypi_url"],
        "homebrew_tap": tool_cfg.get("homebrew_tap", "rxb06/tap"),
        "homebrew_formula_url": tool_cfg.get("homebrew_formula_url", "https://github.com/rxb06/homebrew-tap"),
        "advisories_url": tool_cfg["advisories_url"],
        "security_email": tool_cfg["security_email"],
        "action_uses": tool_cfg.get("action_uses", "rxb06/credactor"),
        "precommit_repo": tool_cfg.get("precommit_repo", repo_url),
        "maintainer": site_cfg["maintainer"],
        "license": site_cfg["license"],
        "css_href": css_href,
        "css_sri": css_sri,
        "theme_js_href": theme_js_href,
        "theme_js_sri": theme_js_sri,
        "site_js_href": site_js_href,
        "site_js_sri": site_js_sri,
        "og_image_url": f"{site_url}/static/og-image.png",
    }

    written_routes: list[str] = []

    def emit(
        route: str,
        title: str,
        description: str,
        body_html: str,
        *,
        extra_scripts: str = "",
        extra_head: str = "",
    ) -> None:
        canonical = site_url + (route if route != "/404.html" else "/404.html")
        is_docs = route.startswith("/docs/")
        try_current = ' aria-current="page"' if route == "/try/" else ""
        try_nav = f'<a href="/try/"{try_current}>Try it</a>' if playground_enabled else ""
        md_alternate = MARKDOWN_ALTERNATES.get(route)
        if md_alternate:
            extra_head += f'  <link rel="alternate" type="text/markdown" href="{md_alternate}">\n'
        full = base_tpl.substitute(
            **common_ctx,
            try_nav=try_nav,
            docs_aria_current=' aria-current="page"' if is_docs else "",
            trust_aria_current=' aria-current="page"' if route == "/trust/" else "",
            title=html.escape(title),
            description=html.escape(description),
            canonical_url=html.escape(canonical, quote=True),
            body=body_html,
            extra_scripts=extra_scripts,
            extra_head=extra_head,
        )
        _write_page(out_dir, route, full)
        written_routes.append(route)

    # Static template pages
    home_body = _load_template(root, "home.html").substitute(**common_ctx)
    emit("/", f"credactor {info['version']} - secret redaction CLI", "Credactor finds hardcoded secrets in source code and replaces them in place. It also fixes findings from Gitleaks, TruffleHog and Betterleaks reports.", home_body)

    if playground_enabled:
        try_body = _load_template(root, "try.html").substitute(**common_ctx)
        emit(
            "/try/",
            "Try Credactor in your browser",
            "Run the credactor wheel locally inside your browser.",
            try_body,
            extra_scripts=try_extra_scripts,
            extra_head=TRY_PAGE_CSP_META,
        )

    modules_table_html, module_count, module_total_lines = _render_modules_table(
        root, repo_url, info["tag"]
    )
    playground_trust_section = ""
    if playground_enabled:
        playground_trust_section = (
            '<h2 id="playground-wheel">The playground runs the same file '
            '<a class="heading-anchor" href="#playground-wheel" aria-label="Link to section">#</a></h2>'
            f'<p>The <a href="/try/">browser playground</a> fetches <code>/vendor/{html.escape(info["wheel"])}</code> '
            f'from this domain and checks its SHA-256 against <code>{html.escape(wheel_sha256)}</code> before installing '
            "it into Pyodide. Compare that digest with the <code>sha256sum</code> output from PyPI above.</p>"
        )

    trust_body = _load_template(root, "trust.html").substitute(
        **common_ctx,
        modules_table_html=modules_table_html,
        module_count=module_count,
        module_total_lines=module_total_lines,
        playground_trust_section=playground_trust_section,
    )
    emit("/trust/", f"Verify Credactor {info['version']}", "Check that the Credactor release on PyPI matches its tagged source.", trust_body)
    plain_text_files: list[Path] = []
    trust_md_path = out_dir / TRUST_MARKDOWN_PATH.lstrip("/")
    trust_md_path.write_text(
        markdown_from_trust_html(trust_body, site_url=site_url, version=info["version"]), encoding="utf-8"
    )
    plain_text_files.append(trust_md_path)

    docs_idx_body = _load_template(root, "docs_index.html").substitute(**common_ctx)
    emit("/docs/", f"Documentation - credactor {info['version']}", "Documentation index for Credactor.", docs_idx_body)

    licenses_body = _load_template(root, "licenses.html").substitute(
        **common_ctx,
        licenses_html=_render_licenses_html(root),
    )
    emit("/licenses/", "Third-party notices - credactor.dev", "Licences and checksums for self-hosted assets.", licenses_body)

    not_found_body = _load_template(root, "404.html").substitute(**common_ctx)
    emit("/404.html", "File not found - credactor.dev", "Page not found.", not_found_body)

    # Flags index page
    flags_body = _load_template(root, "flags.html").substitute(
        **common_ctx,
        flags_html=flags_html,
        toc_html=_render_flags_toc(flags),
        pager_html=_render_pager("/docs/flags/"),
    )
    emit("/docs/flags/", f"Flag index - credactor {info['version']}", "All Credactor CLI flags and options.", flags_body)

    # Rendered Markdown pages
    docs_tpl = _load_template(root, "docs.html")
    security_tpl = _load_template(root, "security.html")
    changelog_tpl = _load_template(root, "changelog.html")

    for site_path, rdoc in docs.items():
        source_blob_url = f"{repo_url}/blob/{info['tag']}/{rdoc.source_rel}"
        if site_path == "/security/":
            body = security_tpl.substitute(
                **common_ctx,
                doc_html=rdoc.html,
                toc_html=_render_toc(rdoc.headings),
            )
            emit("/security/", "Security policy - credactor.dev", "Report a vulnerability in Credactor.", body)
        elif site_path == "/changelog/":
            body = changelog_tpl.substitute(
                **common_ctx,
                doc_html=rdoc.html,
                toc_html=_render_toc(rdoc.headings, levels=(2,)),
                source_blob_url=html.escape(source_blob_url, quote=True),
            )
            emit("/changelog/", f"Changelog - credactor {info['version']}", "Release history for Credactor.", body)
        else:
            body = docs_tpl.substitute(
                **common_ctx,
                source_rel=html.escape(rdoc.source_rel),
                source_blob_url=html.escape(source_blob_url, quote=True),
                toc_html=_render_toc(rdoc.headings),
                doc_html=rdoc.html,
                pager_html=_render_pager(site_path),
            )
            emit(site_path, f"{rdoc.title} - credactor {info['version']}", f"{rdoc.title} for Credactor.", body)

    for source_rel, md_route in MARKDOWN_COPIES.items():
        md_out = out_dir / md_route.lstrip("/")
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(
            markdown_copy_of_tool_doc(
                (root / "tool" / source_rel).read_text(encoding="utf-8"),
                source_rel,
                repo_url=repo_url,
                tag=info["tag"],
                site_url=site_url,
                tool_dir=root / "tool",
            ),
            encoding="utf-8",
        )
        plain_text_files.append(md_out)

    llms_path = out_dir / "llms.txt"
    llms_path.write_text(
        _load_template(root, "llms.txt").substitute(**common_ctx, site_url=site_url), encoding="utf-8"
    )
    plain_text_files.append(llms_path)
    check_plain_text_links(out_dir, site_url, plain_text_files)

    well_known = out_dir / ".well-known"
    well_known.mkdir(parents=True, exist_ok=True)
    (well_known / "security.txt").write_text(build_security_txt(config), encoding="utf-8")
    _write_sitemap_and_robots(out_dir, site_url, written_routes)

    run_build_checks(root, out_dir, config, parser_options, font_cmap_reader=font_cmap_reader)

    print(
        f"Built {len(written_routes)} pages into {out_dir} for credactor {info['version']} "
        f"({len(flags)} flags, {len(parser_options)} options)"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build credactor.dev static site.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Site repository root directory.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output directory (defaults to <root>/dist).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out_dir = (args.out if args.out is not None else root / "dist").resolve()

    try:
        build_site(root, out_dir)
    except BuildError as exc:
        print(f"BUILD FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
