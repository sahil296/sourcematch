#!/usr/bin/env python3
"""
sourcematch - check that a PyPI release matches its GitHub source.

v0.1: pure-Python wheels only. Stdlib + git, no accounts, no API keys.

Usage:
    python sourcematch.py requests
    python sourcematch.py requests==2.32.3
    python sourcematch.py flask --json
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .features import extract, suspicion_score
from . import net

PYPI_JSON = "https://pypi.org/pypi/{name}/json"
PYPI_JSON_VER = "https://pypi.org/pypi/{name}/{version}/json"
UA = {"User-Agent": "sourcematch/0.1 (+https://github.com/sahil296)"}

# Files that are legitimately generated at build time (not in git).
GENERATED_PATTERNS = [
    re.compile(r"(^|/)_?version\.py$"),
    re.compile(r"(^|/)__about__\.py$"),
    re.compile(r"(^|/)_version_info\.py$"),
    re.compile(r"(^|/)py\.typed$"),
]

# Things inside a release that deserve a hard look if they aren't in source.
HIGH_RISK_SUFFIXES = (".pth", ".so", ".pyd", ".dll", ".dylib", ".exe", ".bin")


@dataclass
class FileResult:
    path: str
    status: str  # MATCH | MODIFIED | NOT_IN_SOURCE | GENERATED
    risk: str = "none"  # none | low | high
    source_path: str | None = None
    note: str = ""
    score: float | None = None
    features: dict | None = None


@dataclass
class Report:
    package: str
    version: str
    wheel: str | None = None
    repo: str | None = None
    tag: str | None = None
    commit: str | None = None        # exact source commit from a signed PyPI attestation
    sha256: str | None = None        # digest of the exact artifact that was analysed
    other_builds: int = 0            # platform-specific wheels pip may install instead (not verified)
    verdict: str = "UNKNOWN"
    error: str | None = None
    files: list[FileResult] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)   # report-level high-risk findings
    advisories: dict | None = None                       # OSV.dev
    provenance: dict | None = None                       # PyPI PEP 740 attestations
    timings: dict[str, float] = field(default_factory=dict)  # seconds per step
    history: list[dict] = field(default_factory=list)   # malware in OTHER releases of this project

    def timed(self, step: str, t0: float) -> None:
        self.timings[step] = round(self.timings.get(step, 0) + time.perf_counter() - t0, 2)

    def counts(self) -> dict[str, int]:
        c: dict[str, int] = {}
        for f in self.files:
            c[f.status] = c.get(f.status, 0) + 1
        return c


# ---------------------------------------------------------------- PyPI

MAX_DOWNLOAD = 300 * 1024 * 1024  # the biggest pure-Python wheels are tens of MB


def http_get(url: str, timeout: int = 30, max_bytes: int = MAX_DOWNLOAD) -> bytes:
    """GET with a hard size cap, so a hostile server can't exhaust memory."""
    req = urllib.request.Request(url, headers=UA)
    with net.urlopen(req, timeout=timeout) as r:
        declared = r.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise ValueError(f"download too large ({int(declared)} bytes > {max_bytes})")
        buf = bytearray()
        while chunk := r.read(1 << 20):
            buf += chunk
            if len(buf) > max_bytes:
                raise ValueError(f"download too large (> {max_bytes} bytes)")
        return bytes(buf)


def pypi_meta(name: str, version: str | None) -> dict:
    url = (PYPI_JSON_VER.format(name=name, version=version) if version
           else PYPI_JSON.format(name=name))
    return json.loads(http_get(url))


def find_repo(info: dict) -> str | None:
    """Pick the most likely source repo (GitHub, GitLab, Codeberg, Bitbucket) from PyPI metadata."""
    from .intel import repo_id
    candidates: list[tuple[int, str]] = []
    urls = dict(info.get("project_urls") or {})
    if info.get("home_page"):
        urls["home_page"] = info["home_page"]
    preferred = ("source", "source code", "repository", "code", "github", "homepage", "home_page")
    for key, url in urls.items():
        if not url:
            continue
        rid = repo_id(url)
        if not rid or rid.split("/")[1] in ("sponsors", "orgs"):
            continue
        rank = preferred.index(key.lower()) if key.lower() in preferred else len(preferred)
        candidates.append((rank, "https://" + _cased(url, rid)))
    candidates.sort()
    return candidates[0][1] if candidates else None


def _cased(url: str, rid: str) -> str:
    """Keep the URL's original letter case for the repo path (some hosts are case-sensitive)."""
    m = re.search(re.escape(rid.split("/", 1)[1]), url, re.I)
    return rid.split("/")[0] + "/" + (m.group(0) if m else rid.split("/", 1)[1])


def pick_wheel(release_files: list[dict]) -> dict | None:
    wheels = [f for f in release_files if f["filename"].endswith(".whl")]
    pure = [w for w in wheels if w["filename"].endswith("-none-any.whl")]
    return (pure or [None])[0]


# ---------------------------------------------------------------- git

GIT = shutil.which("git") or "git"
# Keep the user's environment (HOME/TMPDIR let macOS's git shim use its cache), but never prompt.
GIT_ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "echo", "GCM_INTERACTIVE": "never",
           "GIT_CONFIG_NOSYSTEM": "1"}


def run_git(*args: str, cwd: Path | None = None, timeout: int = 120) -> str:
    # stdin=DEVNULL is essential under MCP: our stdin IS the JSON-RPC channel from the client.
    p = subprocess.run([GIT, "-c", "credential.helper=", *args], cwd=cwd, capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=timeout, env=GIT_ENV)
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {p.stderr.strip()[:200]}")
    return p.stdout


def find_tag(repo: str, name: str, version: str) -> str | None:
    out = run_git("ls-remote", "--tags", "--refs", repo)
    tags = {line.split("refs/tags/", 1)[1] for line in out.splitlines() if "refs/tags/" in line}
    norm = name.lower().replace("_", "-")
    candidates = [
        version, f"v{version}", f"{name}-{version}", f"{norm}-{version}",
        f"{name}-v{version}", f"{norm}-v{version}", f"release-{version}",
        f"{name}/{version}", f"{name}@{version}", f"{norm}@{version}",
    ]
    for c in candidates:
        if c in tags:
            return c
    # case-insensitive fallback
    low = {t.lower(): t for t in tags}
    for c in candidates:
        if c.lower() in low:
            return low[c.lower()]
    # unusual schemes (release_v3.12, pkg-name-3.12, rel_3.12): accept the ONE tag that ends
    # with exactly this version. The boundary stops '13.12' or '3.12.1' from matching '3.12'.
    ends = re.compile(rf"(?:^|[^0-9.]){re.escape(version)}$")
    hits = [t for t in tags if ends.search(t)]
    return hits[0] if len(hits) == 1 else None


def clone_tag(repo: str, tag: str, dest: Path) -> None:
    run_git("clone", "--quiet", "--depth", "1", "--branch", tag, repo, str(dest), timeout=300)


def clone_commit(repo: str, sha: str, dest: Path) -> None:
    """Fetch exactly one commit (GitHub, GitLab, Codeberg and Bitbucket all allow fetch-by-SHA)."""
    dest.mkdir(parents=True)
    run_git("init", "--quiet", cwd=dest)
    run_git("fetch", "--quiet", "--depth", "1", repo, sha, cwd=dest, timeout=300)
    run_git("checkout", "--quiet", "FETCH_HEAD", cwd=dest)


# ---------------------------------------------------------------- compare

def normalize(data: bytes) -> bytes:
    """Ignore CRLF vs LF and trailing whitespace at EOF."""
    return data.replace(b"\r\n", b"\n").rstrip()


def digest(data: bytes) -> str:
    return hashlib.sha256(normalize(data)).hexdigest()


def index_source(root: Path) -> dict[str, list[Path]]:
    """Map 'a/b/c.py' suffixes -> files, so wheel paths can be located under src/ etc."""
    idx: dict[str, list[Path]] = {}
    real_root = root.resolve()
    for p in root.rglob("*"):
        if ".git" in p.parts or not p.is_file():
            continue
        if not p.resolve().is_relative_to(real_root):
            continue  # a repo symlink must not make us read files elsewhere on this machine
        rel = p.relative_to(root).as_posix()
        idx.setdefault(rel, []).append(p)
    return idx


def package_root(wheel_paths: list[str], idx: dict[str, list[Path]]) -> str:
    """Where does the wheel's code live in the repo? Every wheel file votes for the prefix
    under which it exists ('', 'src/', 'src/httpx2/' in a monorepo...); the most votes wins,
    so a same-named file under tests/ can't be picked by accident."""
    by_name: dict[str, list[str]] = {}
    for rel in idx:
        by_name.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)
    votes: dict[str, int] = {}
    for wp in wheel_paths:
        for rel in by_name.get(wp.rsplit("/", 1)[-1], []):
            if rel == wp or rel.endswith("/" + wp):
                prefix = rel[: len(rel) - len(wp)]
                votes[prefix] = votes.get(prefix, 0) + 1
    return max(votes, key=lambda p: (votes[p], -len(p))) if votes else ""


def locate(wheel_path: str, idx: dict[str, list[Path]], root: Path, prefix: str = "") -> Path | None:
    if prefix and prefix + wheel_path in idx:
        return idx[prefix + wheel_path][0]
    if wheel_path in idx:
        return idx[wheel_path][0]
    # common layouts: src/<pkg>, lib/<pkg>, python/<pkg>
    for prefix in ("src/", "lib/", "python/", "src/python/"):
        if prefix + wheel_path in idx:
            return idx[prefix + wheel_path][0]
    # last resort: unique suffix match
    hits = [paths[0] for rel, paths in idx.items() if rel.endswith("/" + wheel_path)]
    return hits[0] if len(hits) == 1 else None


def _statements(data: bytes) -> list[bytes]:
    """Split code into statements on newlines and ';' (how .pth files get built from multi-line source)."""
    parts = re.split(rb"[;\n]", normalize(data))
    return [p.strip() for p in parts if p.strip()]


def content_in_source(path: str, data: bytes, idx: dict[str, list[Path]]) -> str | None:
    """Find the source file that explains a build-generated file.

    Strict on purpose, so it can't become a hiding spot:
      * EVERY statement of the file must appear in ONE source file, and
      * for .pth files, that same source file must also mention the .pth name.
    A trojaned .pth adds a statement (e.g. os.system(...)) that no source file has -> stays flagged.
    """
    stmts = _statements(data)
    if not stmts or sum(map(len, stmts)) < 20:  # too little to count as evidence
        return None
    stem = Path(path).stem.encode()
    for rel, paths in idx.items():
        if not rel.endswith((".py", ".cfg", ".toml", ".txt", ".pth", ".in")):
            continue
        try:
            text = normalize(paths[0].read_bytes())
        except OSError:
            continue
        if path.endswith(".pth") and stem not in text:
            continue
        if all(st in text for st in stmts):
            return rel
    return None


VERSION_LINE = re.compile(rb"""^\s*(__version__|version|VERSION|__version_info__)\s*[:=]\s*["'(]?[\w.+\-, ]*["')]?\s*(#.*)?$""")


def only_version_changed(old: bytes, new: bytes) -> bool:
    """True if the ONLY difference is version assignments (setuptools-scm & co).
    Same number of lines, every differing line is a plain version literal -> nothing else can sneak in."""
    a, b = normalize(old).split(b"\n"), normalize(new).split(b"\n")
    if len(a) != len(b):
        return False
    diffs = [(x, y) for x, y in zip(a, b) if x != y]
    return bool(diffs) and all(VERSION_LINE.match(x) and VERSION_LINE.match(y) for x, y in diffs)


def classify_missing(path: str) -> tuple[str, str, str]:
    if any(p.search(path) for p in GENERATED_PATTERNS):
        return "GENERATED", "low", "commonly generated at build time"
    if path.endswith(".pth"):
        return "NOT_IN_SOURCE", "high", ".pth file runs code at interpreter startup"
    if path.endswith(HIGH_RISK_SUFFIXES):
        return "NOT_IN_SOURCE", "high", "binary in a pure-Python wheel"
    if path.endswith(".py"):
        return "NOT_IN_SOURCE", "high", "Python code not present in tagged source"
    return "NOT_IN_SOURCE", "low", ""


SCORABLE = (".py", ".pth", ".pyw")


def score_file(fr: FileResult, data: bytes, src_data: bytes | None) -> None:
    """Attach features + score. For modified files, score only what was ADDED vs source."""
    if not fr.path.endswith(SCORABLE):
        return
    new = extract(data)
    if src_data is not None:
        old = extract(src_data)
        delta = {k: max(new[k] - old[k], 0) for k in new}
        delta["entropy"], delta["max_line_len"] = new["entropy"], new["max_line_len"]
        delta["parse_error"] = new["parse_error"] and not old["parse_error"]
        if new["max_line_len"] <= old["max_line_len"]:
            delta["max_line_len"] = 0
        if new["entropy"] <= old["entropy"] + 0.2:
            delta["entropy"] = 0
        new = delta
    fr.features = new
    fr.score = suspicion_score(new)
    if fr.score >= 40:
        fr.risk = "high"
        fr.note = (fr.note + "; " if fr.note else "") + f"suspicious code score {fr.score:.0f}"


# Archive limits: a wheel is untrusted input. Declared sizes bound what zipfile will read.
MAX_ENTRIES = 50_000
MAX_FILE = 100 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
MAX_RATIO = 200
DATA_SCHEMES = ("purelib", "platlib", "scripts", "headers", "data")
STARTUP_FILES = ("sitecustomize.py", "usercustomize.py")


class UnsafeWheel(ValueError):
    """The archive is malformed or hostile enough that we refuse to analyse it."""


def wheel_entries(zf: zipfile.ZipFile, report: Report) -> list[tuple[zipfile.ZipInfo, str, str]]:
    """Every file pip would install, as (info, scheme, path-as-installed-in-its-scheme).

    Wheels have one top-level NAME-VER.dist-info/ (metadata, not installed as code) and an optional
    NAME-VER.data/<scheme>/ whose contents pip installs into site-packages (purelib/platlib), the
    environment's bin/ (scripts) or the prefix (data). Everything outside those is site-packages."""
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise UnsafeWheel(f"wheel has {len(infos)} entries (limit {MAX_ENTRIES})")
    total = 0
    for i in infos:
        if i.file_size > MAX_FILE:
            raise UnsafeWheel(f"{i.filename} is {i.file_size} bytes uncompressed (limit {MAX_FILE})")
        if i.file_size > 10_000_000 and i.compress_size and i.file_size / i.compress_size > MAX_RATIO:
            raise UnsafeWheel(f"{i.filename} looks like a decompression bomb")
        total += i.file_size
    if total > MAX_TOTAL:
        raise UnsafeWheel(f"wheel expands to {total} bytes (limit {MAX_TOTAL})")

    names = [i.filename for i in infos]
    dupes = sorted(n for n, k in Counter(names).items() if k > 1)  # linear: hostile archives can be huge
    if dupes:
        report.findings.append(f"duplicate archive entries {dupes[:3]}: an installer may use a different "
                               "copy than the one checked")
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    dist_infos = sorted(t for t in tops if t.endswith(".dist-info"))
    if len(dist_infos) > 1:
        report.findings.append(f"more than one .dist-info directory: {dist_infos[:3]}")
    meta_dir = dist_infos[0] if dist_infos else None

    out = []
    for i in infos:
        n = i.filename
        if i.is_dir():
            continue
        if n.startswith("/") or "\\" in n or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"):
            report.findings.append(f"unsafe path in archive: {n!r}")
            continue
        top, _, rest = n.partition("/")
        if meta_dir and top == meta_dir:
            continue
        if top.endswith(".data") and rest:
            scheme, _, inner = rest.partition("/")
            if scheme not in DATA_SCHEMES or not inner:
                report.findings.append(f"unknown install location in archive: {n!r}")
                continue
            out.append((i, scheme, inner))
        else:
            out.append((i, "purelib", n))
    return out


def classify_extra(scheme: str, path: str) -> tuple[str, str, str] | None:
    """Risk for a file outside site-packages that isn't in the source, or None for normal rules."""
    if scheme == "scripts":
        return "NOT_IN_SOURCE", "high", "installs a command into the environment's bin/ (could shadow pip/python)"
    if scheme == "data":
        if re.match(r"(bin|Scripts)/", path) or "site-packages/" in path or path.endswith((".py", ".pth")):
            return "NOT_IN_SOURCE", "high", "installs code or a command outside the package"
        return "NOT_IN_SOURCE", "low", "data file"
    if scheme == "headers":
        return "NOT_IN_SOURCE", "low", "C header"
    return None


def _same_script(a: bytes, b: bytes) -> bool:
    """Installers rewrite a script's #! line; compare the rest."""
    strip = lambda x: normalize(x.split(b"\n", 1)[1] if x.startswith(b"#!") and b"\n" in x else x)
    return strip(a) == strip(b)


def compare(wheel_bytes: bytes, src_root: Path, report: Report) -> None:
    idx = index_source(src_root)
    try:
        zf = zipfile.ZipFile(io.BytesIO(wheel_bytes))
    except zipfile.BadZipFile as e:
        raise UnsafeWheel(f"not a valid zip archive: {e}") from e
    with zf:
        entries = wheel_entries(zf, report)
        prefix = package_root([p for _, sch, p in entries if sch in ("purelib", "platlib")], idx)
        for info, scheme, path in entries:
            shown = info.filename
            data = zf.read(info)
            if scheme in ("purelib", "platlib") and path in STARTUP_FILES:
                fr = FileResult(shown, "NOT_IN_SOURCE", "high", None,
                                f"{path} runs on every Python start in this environment")
                score_file(fr, data, None)
                report.files.append(fr)
                continue
            if scheme in ("purelib", "platlib"):
                src = locate(path, idx, src_root, prefix)
            else:
                name = Path(path).name
                cands = [ps[0] for rel, ps in idx.items() if rel == path or rel.endswith("/" + path)] or \
                        [ps[0] for rel, ps in idx.items() if rel.rsplit("/", 1)[-1] == name]
                src = cands[0] if len(cands) == 1 else None
            if src is not None and scheme == "scripts" and _same_script(data, src.read_bytes()):
                report.files.append(FileResult(shown, "MATCH", "none", src.relative_to(src_root).as_posix()))
                continue
            if src is None:
                extra = classify_extra(scheme, path)
                status, risk, note = extra or classify_missing(path)
                if status == "NOT_IN_SOURCE":
                    origin = content_in_source(path, data, idx)
                    if origin:
                        status, risk = "GENERATED", "low"
                        note = f"content found in source ({origin})"
                fr = FileResult(shown, status, risk, None, note)
                score_file(fr, data, None)
                report.files.append(fr)
                continue
            rel = src.relative_to(src_root).as_posix()
            if digest(data) == digest(src.read_bytes()):
                report.files.append(FileResult(shown, "MATCH", "none", rel))
            else:
                status, risk, note = "MODIFIED", "high" if path.endswith(".py") or scheme == "scripts" else "low", ""
                if any(p.search(path) for p in GENERATED_PATTERNS):
                    status, risk, note = "GENERATED", "low", "version file rewritten at build"
                elif only_version_changed(src.read_bytes(), data):
                    status, risk, note = "GENERATED", "low", "only the version string was set at build"
                fr = FileResult(shown, status, risk, rel, note)
                score_file(fr, data, src.read_bytes())
                report.files.append(fr)
        # .pth files can also hide in the wheel root via .data/purelib
        for info in zf.infolist():
            if info.filename.endswith(".pth") and not any(f.path == info.filename for f in report.files):
                report.files.append(FileResult(info.filename, "NOT_IN_SOURCE", "high", None,
                                               ".pth file runs code at interpreter startup"))


ARCHIVE_ERRORS = (UnsafeWheel, zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, EOFError,
                  OSError, ValueError)


def safe_compare(wheel_bytes: bytes, src_root: Path, report: Report) -> None:
    """compare(), but a malformed or hostile archive becomes UNVERIFIED - never a match."""
    try:
        compare(wheel_bytes, src_root, report)
    except ARCHIVE_ERRORS as e:
        report.files.clear()
        report.error = f"refused to analyse the wheel: {e}"


def apply_history(report: Report, hist) -> None:
    """Known, recurring non-source files (e.g. setuptools' .pth) get context, not silence."""
    for f in report.files:
        if f.status in ("NOT_IN_SOURCE", "MODIFIED") and (f.score or 0) < 40:
            seen = hist.baseline(report.package, f.path, report.version)
            if seen:
                f.note = (f.note + "; " if f.note else "") + f"also in {seen} earlier version(s)"
                if f.risk == "high" and not f.path.endswith(".pth"):
                    f.risk = "low"


def verdict(report: Report) -> str:
    if report.advisories and report.advisories.get("malicious"):
        return "KNOWN_MALICIOUS"
    if report.findings:
        return "MISMATCH"
    if report.error:
        return "UNVERIFIED"
    if any(f.risk == "high" for f in report.files):
        return "MISMATCH"
    if any(f.status in ("MODIFIED", "NOT_IN_SOURCE") for f in report.files):
        return "MINOR_DIFFS"
    return "MATCH"


# ---------------------------------------------------------------- main flow

def check(spec: str, use_intel: bool = True) -> Report:
    name, _, version = spec.partition("==")
    t0 = time.perf_counter()
    try:
        meta = pypi_meta(name, version or None)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        # Gone from PyPI. Malware is usually deleted after it's caught - but old
        # requirements files still pin it, so ask OSV before calling it "not found".
        report = Report(package=name, version=version or "?",
                        error=f"not on PyPI (HTTP 404) - removed or never existed")
        if use_intel:
            from .intel import osv
            report.advisories = osv(name, version or None)
        report.timed("pypi_meta", t0)
        report.verdict = verdict(report)
        return report
    info = meta["info"]
    version = version or info["version"]
    report = Report(package=info["name"], version=version)
    report.timed("pypi_meta", t0)

    files = meta.get("urls") or meta.get("releases", {}).get(version, [])
    wheel = pick_wheel(files)
    if not wheel:
        report.error = "no pure-Python wheel (compiled packages are out of scope in v0.1)"
        report.verdict = verdict(report)
        return report
    report.wheel = wheel["filename"]
    report.other_builds = sum(1 for f in files if f["filename"].endswith(".whl")
                              and not f["filename"].endswith("-none-any.whl"))
    report.repo = find_repo(info)

    if use_intel:
        from .intel import Cache, osv, provenance, repo_id
        cache = Cache()
        t0 = time.perf_counter()
        report.advisories = osv(info["name"], version, cache)
        report.timed("osv", t0)
        if report.advisories.get("malicious"):
            report.verdict = verdict(report)
            return report  # known malware: no need to clone anything
        # This version is clean - but was the project ever hijacked? (e.g. mem8 6.0.1)
        past = osv(info["name"], None, cache)
        report.history = [m for m in past.get("malicious", []) if version not in m.get("versions", [])]
        t0 = time.perf_counter()
        sha = wheel.get("digests", {}).get("sha256")
        report.provenance = provenance(info["name"], version, wheel["filename"], cache, sha256=sha)
        report.timed("provenance", t0)
        if report.provenance.get("verified") is False:
            report.findings.append("signed build record failed independent Sigstore verification: "
                                   + report.provenance.get("verification", ""))
        attested: dict[str, str | None] = {}           # repo id -> commit
        for p in (report.provenance.get("publishers", []) if report.provenance.get("verified") is not False else []):
            subjects = p.get("subject_sha256") or []
            if sha and subjects and sha not in subjects:
                report.findings.append("signed attestation was issued for a different file than this wheel")
                continue
            host = {"GitHub": "github.com", "GitLab": "gitlab.com"}.get(p.get("kind"))
            rid = repo_id(p.get("source_repo")) or (repo_id(f"{host}/{p['repository']}")
                                                    if host and p.get("repository") else None)
            if rid:
                attested[rid] = p.get("source_commit") if subjects else None
        claimed = repo_id(report.repo)
        if attested and claimed and claimed not in attested:
            report.findings.append(
                f"signed attestation says this file was built from {sorted(attested)[0]}, "
                f"but PyPI metadata claims {claimed}")
        if attested and (not report.repo or claimed not in attested):
            report.repo = "https://" + sorted(attested)[0]  # trust the signed source
        report.commit = attested.get(repo_id(report.repo) or "")

    if not report.repo:
        report.error = "no source repository (GitHub/GitLab/Codeberg/Bitbucket) in PyPI metadata"
        report.verdict = verdict(report)
        return report

    # Prefer the commit the release was provably built from; fall back to guessing a tag.
    src_ok = False
    tmpdir = tempfile.TemporaryDirectory(prefix="sourcematch-")
    src = Path(tmpdir.name) / "src"
    if report.commit:
        t0 = time.perf_counter()
        try:
            clone_commit(report.repo, report.commit, src)
            src_ok = True
        except (RuntimeError, subprocess.TimeoutExpired):  # host refused fetch-by-SHA: use tags
            shutil.rmtree(src, ignore_errors=True)
            report.commit = None
        report.timed("git_clone", t0)
    with tmpdir:
        return _finish(report, info, version, wheel, src, src_ok)


def _finish(report: Report, info: dict, version: str, wheel: dict, src: Path, src_ok: bool) -> Report:
    if not src_ok:
        t0 = time.perf_counter()
        try:
            report.tag = find_tag(report.repo, info["name"], version)
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            report.error = str(e)
        report.timed("git_tags", t0)
        if not report.tag and not report.error:
            report.error = (f"no git tag found for version {version}, and no signed attestation "
                            "naming its source commit")
        if report.error:
            report.verdict = verdict(report)
            return report

    t0 = time.perf_counter()
    wheel_bytes = http_get(wheel["url"], timeout=120)
    report.timed("wheel_download", t0)
    expected = wheel.get("digests", {}).get("sha256")
    report.sha256 = hashlib.sha256(wheel_bytes).hexdigest()
    if not expected:
        report.error = "PyPI gave no sha256 for this file, so its integrity can't be checked"
        report.verdict = verdict(report)
        return report
    if report.sha256 != expected:
        report.error = "downloaded wheel does not match PyPI sha256"
        report.verdict = verdict(report)
        return report

    if not src_ok:
        t0 = time.perf_counter()
        try:
            clone_tag(report.repo, report.tag, src)
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            report.error = str(e)
            report.verdict = verdict(report)
            return report
        finally:
            report.timed("git_clone", t0)
    t0 = time.perf_counter()
    safe_compare(wheel_bytes, src, report)
    report.timed("compare", t0)

    report.verdict = verdict(report)
    return report


def check_local(wheel_file: Path, repo: str, tag: str) -> Report:
    """Check a local wheel against a repo/tag (testing, or vetting a vendored wheel)."""
    report = Report(package=wheel_file.name.split("-")[0], version=tag,
                    wheel=wheel_file.name, repo=repo, tag=tag,
                    sha256=hashlib.sha256(wheel_file.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="sourcematch-") as tmp:
        src = Path(tmp) / "src"
        try:
            clone_tag(repo, tag, src)
        except RuntimeError as e:
            report.error = str(e)
        else:
            safe_compare(wheel_file.read_bytes(), src, report)
    report.verdict = verdict(report)
    return report


# ---------------------------------------------------------------- dependency resolution

def _uv() -> str | None:
    """uv, if available: on PATH, or next to the uvx/python running us."""
    found = shutil.which("uv")
    if found:
        return found
    for d in {Path(sys.executable).parent, *(Path(p).parent for p in [shutil.which("uvx") or ""] if p)}:
        if (d / "uv").exists():
            return str(d / "uv")
    return None


def _compile(uv: str, specs: list[str], timeout: int) -> list[str]:
    """Exact pins for specs and everything they pull in. --no-build: never run a package's
    setup.py to learn its dependencies. --no-config/--default-index: resolve against PyPI, the
    index we verify against, whatever the local pip/uv configuration says."""
    p = subprocess.run([uv, "pip", "compile", "-", "--no-build", "--no-config", "--default-index",
                        "https://pypi.org/simple", "--quiet", "--no-header", "--no-annotate", "--color", "never"],
                       input="\n".join(specs), capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, "UV_NO_PROGRESS": "1"})
    if p.returncode != 0:
        msg = " ".join(ln.strip(" ╰─▶│") for ln in p.stderr.splitlines() if ln.strip())[:200]
        raise RuntimeError(msg or f"uv exited {p.returncode}")
    return [ln.split(";")[0].strip() for ln in p.stdout.splitlines()
            if ln.strip() and not ln.lstrip().startswith(("#", "-"))]


def resolve_dependencies(specs: list[str], timeout: int = 60) -> tuple[list[str], list[str]]:
    """(specs plus every transitive dependency, pinned; problems). The packages asked for come
    first. Anything that can't be resolved stays in the list as given, so it is still checked."""
    if not specs:
        return [], []
    uv = _uv()
    if not uv:
        return list(specs), ["dependencies not resolved: uv isn't installed"]
    problems: list[str] = []
    try:
        pins = _compile(uv, specs, timeout)
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
        pins = []
        for spec in specs[:10]:  # one bad name (e.g. a deleted typo-squat) mustn't hide the rest
            try:
                pins += _compile(uv, [spec], timeout // 2)
            except (RuntimeError, subprocess.TimeoutExpired, OSError) as e2:
                problems.append(f"dependencies of {spec} not resolved: {str(e2)[:120]}")
        if not pins and not problems:
            problems.append(f"dependencies not resolved: {str(e)[:120]}")
    asked = {re.split(r"[=<>!~\[ ;]", s, 1)[0].lower().replace("_", "-") for s in specs}
    name = lambda pin: pin.split("==")[0].lower().replace("_", "-")
    direct = [p for p in pins if name(p) in asked]
    rest = [p for p in pins if name(p) not in asked]
    missing = [s for s in specs if re.split(r"[=<>!~\[ ;]", s, 1)[0].lower().replace("_", "-")
               not in {name(p) for p in pins}]
    return list(dict.fromkeys(direct + missing + rest)), problems


# ---------------------------------------------------------------- shared API (CLI + MCP)

REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:==\s*([A-Za-z0-9.+!_-]+))?")


def parse_pyproject(text: str) -> list[str]:
    """[project].dependencies (PEP 621) and [tool.poetry.dependencies] -> specs."""
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        return []
    data = tomllib.loads(text)
    lines = list(data.get("project", {}).get("dependencies", []))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name, v in poetry.items():
        if name.lower() == "python":
            continue
        pin = v if isinstance(v, str) else (v.get("version", "") if isinstance(v, dict) else "")
        lines.append(f"{name}=={pin}" if re.fullmatch(r"\d[\w.]*", pin or "") else name)
    return parse_requirements("\n".join(lines))


def find_project_deps(folder: str | Path = ".") -> tuple[str | None, list[str]]:
    """What should we check in this folder? Prefer the installed tree of a local virtualenv
    (complete, exact versions, includes transitive deps), then requirements.txt, then pyproject."""
    folder = Path(folder).expanduser()
    for venv in (".venv", "venv", "env"):
        py = folder / venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if py.exists():
            return f"{venv}/ (installed packages)", installed_packages(str(py))
    req = folder / "requirements.txt"
    if req.exists():
        return "requirements.txt", parse_requirements(req.read_text())
    pp = folder / "pyproject.toml"
    if pp.exists():
        deps = parse_pyproject(pp.read_text())
        if deps:
            return "pyproject.toml", deps
    return None, []


SKIP_INSTALLED = {"pip", "setuptools", "wheel", "sourcematch"}


def installed_packages(python: str | None = None) -> list[str]:
    """Every package installed in a Python environment, as name==version.
    Default: the active virtualenv ($VIRTUAL_ENV), else this interpreter."""
    if python is None and os.environ.get("VIRTUAL_ENV"):
        venv = Path(os.environ["VIRTUAL_ENV"])
        python = str(venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
    python = python or sys.executable
    code = ("import importlib.metadata as m, json;"
            "print(json.dumps(sorted({(d.metadata['Name'] or '', d.version) for d in m.distributions()})))")
    out = subprocess.run([python, "-c", code], capture_output=True, text=True, timeout=60,
                         stdin=subprocess.DEVNULL, check=True).stdout
    return [f"{n}=={v}" for n, v in json.loads(out)
            if n and n.lower().replace("_", "-") not in SKIP_INSTALLED]


def parse_requirements(text: str) -> list[str]:
    """requirements.txt -> ['name==1.2', 'other'] (unpinned -> latest). Skips comments/options/URLs."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:", "file:")):
            continue
        m = REQ_LINE.match(line)
        if m:
            out.append(f"{m.group(1)}=={m.group(2)}" if m.group(2) else m.group(1))
    return out


REPORT_SCHEMA = 1  # bump when a field is removed or changes meaning (adding fields doesn't)


def report_dict(r: Report) -> dict:
    """JSON form of a report. Versioned: see docs/report-schema.md."""
    from .rules import status as rules_status
    d = {"schema_version": REPORT_SCHEMA, **asdict(r)}
    d["counts"] = r.counts()
    try:
        d["rules_version"] = rules_status().get("active_version")
    except Exception:
        d["rules_version"] = None
    return d


def _check_safe(spec: str, use_intel: bool) -> Report:
    try:
        return check(spec, use_intel=use_intel)
    except Exception as e:
        return Report(package=spec.partition("==")[0], version=spec.partition("==")[2] or "?",
                      verdict="UNVERIFIED", error=str(e))


def scan(specs: list[str], use_intel: bool = True, db_path: str | None = None,
         workers: int = 8) -> list[Report]:
    """Check many packages in parallel (the work is network-bound); results keep input order.
    Never raises for one bad package."""
    if use_intel:
        from .rules import auto_update
        auto_update()  # at most once a day, 5 s cap, silent on failure
    specs = list(dict.fromkeys(specs))  # de-duplicate, keep order
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(specs)))) as pool:
        reports = list(pool.map(lambda s: _check_safe(s, use_intel), specs))
    if db_path:
        from .db import History
        hist = History(db_path)
        for r in reports:
            if r.version == "?":
                continue  # lookup never succeeded - nothing worth remembering
            if not r.error and r.verdict != "KNOWN_MALICIOUS":
                apply_history(r, hist)
                r.verdict = verdict(r)
            hist.save(r)
    return reports
