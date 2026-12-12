"""
sourcematch MCP server - lets AI assistants (Claude Desktop, Cursor, VS Code...)
vet Python dependencies before installing them.

Runs locally over stdio. Start with:  sourcematch-mcp
"""
from __future__ import annotations

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import __version__
from .core import check_local, parse_requirements, report_dict, scan
from .features import extract, suspicion_score

INSTRUCTIONS = """sourcematch checks Python (PyPI) packages for supply-chain attacks.
Use check_package BEFORE recommending or installing a dependency; check_project to audit
a whole project folder (its .venv, requirements.txt or pyproject.toml). Verdicts:
  MATCH            release matches its GitHub source - good
  MINOR_DIFFS      small explained differences - fine
  MISMATCH         release contains code NOT in its source, or a provenance conflict - do not install, show the findings
  KNOWN_MALICIOUS  listed as malware by OSV/OpenSSF - never install
  UNVERIFIED       could not be checked (no repo/tag, compiled-only package, network) - say so; it is not proof of safety
Known vulnerabilities (CVEs) are reported separately from the verdict.
score_code rates a code snippet 0-100 for malicious behaviour (>=40 = suspicious)."""

mcp = MCPServer(name="sourcematch", version=__version__, instructions=INSTRUCTIONS)
READ = ToolAnnotations(readOnlyHint=True, openWorldHint=True)


def compact(r) -> dict:
    """Small, model-friendly summary: only what matters for a decision."""
    d = report_dict(r)
    adv = d.get("advisories") or {}
    out = {
        "package": d["package"], "version": d["version"], "verdict": d["verdict"], "sha256": d.get("sha256"),
        "unverified_compiled_builds": d.get("other_builds", 0),
        "repo": d["repo"], "tag": d["tag"], "commit": d.get("commit"), "error": d["error"], "findings": d["findings"],
        "known_malicious": adv.get("malicious", []),
        "vulnerabilities": [v["id"] for v in adv.get("vulnerabilities", [])],
        "files_checked": sum(d["counts"].values()),
        "past_malicious_releases": [{"id": m["id"], "versions": m.get("versions", [])} for m in d.get("history", [])],
        "timings_s": d.get("timings", {}),
        "flagged_files": [{k: f[k] for k in ("path", "status", "risk", "score", "note")}
                          for f in d["files"] if f["status"] != "MATCH"],
    }
    prov = d.get("provenance") or {}
    if prov.get("ok"):
        out["provenance"] = prov["publishers"][0] if prov.get("attested") else "none"
        if prov.get("attested"):
            out["signature_verified"] = prov.get("verified")
    if adv and not adv.get("ok", True):
        out["intel_error"] = adv.get("error")
    return out


@mcp.tool(annotations=READ)
def check_package(name: str, version: str | None = None, include_dependencies: bool = False) -> dict:
    """Verify a PyPI package: does the published release match its source, is it known malware
    (OSV/OpenSSF), was it built by signed CI (PEP 740, signature verified with Sigstore)?
    version: exact version, or omit for latest.
    include_dependencies: also check every package it pulls in (resolved with uv, without running
    any setup.py). Use true before adding a package to a project."""
    from .core import resolve_dependencies
    from .rules import home
    spec = f"{name}=={version}" if version else name
    if not include_dependencies:
        return compact(scan([spec], db_path=str(home() / "history.db"))[0])
    specs, problems = resolve_dependencies([spec])
    reports = [compact(r) for r in scan(specs[:60], db_path=str(home() / "history.db"))]
    main, deps = reports[0], reports[1:]
    out = {"package": main, "dependencies": summarize(deps)}
    if problems or len(specs) > 60:
        out["not_checked"] = problems + ([f"{len(specs) - 60} dependencies beyond the first 60"]
                                         if len(specs) > 60 else [])
    return out


@mcp.tool(annotations=READ)
def check_requirements(requirements_text: str) -> dict:
    """Verify every package in a requirements.txt (paste its contents).
    Pinned lines (pkg==1.2) are checked at that version, others at latest."""
    from .rules import home
    specs = parse_requirements(requirements_text)
    if not specs:
        return {"error": "no package lines found"}
    if len(specs) > 50:
        return {"error": f"{len(specs)} packages - send at most 50 per call"}
    reports = [compact(r) for r in scan(specs, db_path=str(home() / "history.db"))]
    return summarize(reports)


ORDER = {"KNOWN_MALICIOUS": 0, "MISMATCH": 1, "UNVERIFIED": 2, "MINOR_DIFFS": 3, "MATCH": 4}


def summarize(reports: list[dict], **extra) -> dict:
    reports.sort(key=lambda r: ORDER.get(r["verdict"], 9))
    summary: dict[str, int] = {}
    for r in reports:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    # problems in full; verified packages as one short line each, to keep the answer small
    return {**extra, "summary": summary,
            "problems": [r for r in reports if r["verdict"] in ("KNOWN_MALICIOUS", "MISMATCH")],
            "unverified": [{"package": r["package"], "version": r["version"], "why": r["error"]}
                           for r in reports if r["verdict"] == "UNVERIFIED"],
            "verified": [f"{r['package']}=={r['version']}" for r in reports
                         if r["verdict"] in ("MATCH", "MINOR_DIFFS")]}


@mcp.tool(annotations=READ)
def check_project(path: str) -> dict:
    """Audit a whole Python project folder on this computer. Uses its virtualenv
    (.venv/venv - the exact installed tree, including transitive dependencies) if present,
    else requirements.txt, else pyproject.toml. Checks up to 60 packages in parallel."""
    from .core import find_project_deps
    from .rules import home
    source, specs = find_project_deps(path)
    if not specs:
        return {"error": f"no .venv, requirements.txt or pyproject.toml dependencies found in {path}"}
    note = None
    if len(specs) > 60:
        note = f"{len(specs)} packages found; checked the first 60. Call again with check_requirements for the rest."
        specs = specs[:60]
    reports = [compact(r) for r in scan(specs, db_path=str(home() / "history.db"))]
    return summarize(reports, source=source, **({"note": note} if note else {}))


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def score_code(code: str) -> dict:
    """Statically score Python code 0-100 for malicious behaviour (exfiltration,
    download-and-run, embedded payloads, persistence, obfuscated imports).
    The code is only parsed, never executed. >=40 means suspicious."""
    f = extract(code.encode())
    s = suspicion_score(f)
    signals = {k: v for k, v in f.items() if v and k not in
               ("n_lines", "max_line_len", "entropy", "url_count", "top_level_calls", "long_string_count")}
    return {"score": s, "verdict": "SUSPICIOUS" if s >= 40 else "OK", "signals": signals}


@mcp.tool(annotations=READ)
def check_local_wheel(wheel_path: str, repo_url: str, tag: str) -> dict:
    """Compare a .whl file on this computer against a GitHub repo at a git tag
    (e.g. a vendored or privately-shared wheel)."""
    return compact(check_local(__import__("pathlib").Path(wheel_path).expanduser(), repo_url, tag))


@mcp.tool(annotations=READ)
def lookup_advisories(name: str, version: str | None = None) -> dict:
    """Live OSV.dev lookup: known-malicious (MAL-*) entries and vulnerabilities for a PyPI package."""
    from .intel import osv
    return osv(name, version, refresh=True)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def scan_history(package: str | None = None, limit: int = 20) -> dict:
    """Past scans saved on this computer (optionally for one package), plus totals."""
    from .db import History
    h = History()
    return {"stats": h.stats(), "recent": h.recent(package, min(max(limit, 1), 100))}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                      idempotentHint=True, openWorldHint=True))
def update_sources() -> dict:
    """Refresh detection rules from the project's GitHub and drop cached OSV results,
    so the next scans use the newest threat data."""
    from .intel import Cache
    from .rules import status, update_rules
    r = update_rules()
    cleared = Cache().clear("osv:")
    return {"rules": r, "osv_cache_cleared": cleared, "now_active": status()}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
def diagnose_network() -> dict:
    """Troubleshoot slow or failing checks: DNS and connect time per address family (IPv4/IPv6)
    to PyPI, OSV and GitHub, proxy settings in effect, and one timed real request."""
    from .net import diagnose
    return diagnose()


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
def deep_check(package: str | None = None, wheel_path: str | None = None) -> dict:
    """Run a package inside a locked-down Docker/Podman container (no network, read-only, bait
    secrets) and report what it does when installed and imported: network, secret reads,
    persistence, spawning programs, hidden code. Catches payloads that static checks can't see
    (decrypted or downloaded at runtime). Give `package` ("name" or "name==version") or a local
    `wheel_path`. Takes ~10-60s. Refuses (runs nothing) if no container runtime is running."""
    from .sandbox import deep, deep_wheel
    if bool(package) == bool(wheel_path):
        return {"ok": False, "error": "give exactly one of package or wheel_path"}
    return deep(package) if package else deep_wheel(wheel_path)


def main() -> None:
    mcp.run("stdio")


if __name__ == "__main__":
    main()
