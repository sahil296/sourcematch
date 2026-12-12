"""
sourcematch command line.

    sourcematch                       check this project (its .venv, requirements.txt or pyproject.toml)
    sourcematch requests flask==3.1   check specific packages
    sourcematch --env                 check everything installed in the active environment
    sourcematch -r requirements.txt   check a requirements file
    sourcematch doctor | stats | update | score FILE
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import (Report, check_local, find_project_deps, installed_packages, parse_requirements,
                   report_dict, scan)

COLORS = {"MATCH": "\033[32m", "MINOR_DIFFS": "\033[32m", "MISMATCH": "\033[31m",
          "KNOWN_MALICIOUS": "\033[41;97m", "UNVERIFIED": "\033[33m"}
ICONS = {"MATCH": "✔", "MINOR_DIFFS": "✔", "MISMATCH": "✘", "KNOWN_MALICIOUS": "✘", "UNVERIFIED": "?"}
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"
RED, GREEN, YELLOW = "\033[31m", "\033[32m", "\033[33m"
TTY = sys.stdout.isatty()


def c(code: str, text: str) -> str:
    return f"{code}{text}{RESET}" if TTY else text


def reason(r: Report) -> str:
    """One short line: why this verdict."""
    adv = r.advisories or {}
    if r.verdict == "KNOWN_MALICIOUS":
        m = adv["malicious"][0]
        return f"known malware: {m['id']} {m['summary'][:60]}"
    if r.findings:
        return r.findings[0]
    if r.verdict == "MISMATCH":
        bad = [f.path for f in r.files if f.risk == "high"]
        return f"{len(bad)} file(s) not matching source: {', '.join(bad[:3])}"
    if r.verdict == "UNVERIFIED":
        return (r.error or "could not verify").replace(" (compiled packages are out of scope in v0.1)",
                                                       " (compiled package)")
    prov = r.provenance or {}
    if prov.get("attested"):
        text = f"signed build from {prov['publishers'][0].get('repository')}" + (
            " (signature verified)" if prov.get("verified") else " (signature not independently verified)")
    else:
        n = sum(r.counts().values())
        text = f"{n} file{'s' if n != 1 else ''} match source"
    if r.other_builds:
        text += f" - pure-Python build only; {r.other_builds} compiled build(s) not verified"
    if r.history:
        bad = ", ".join(v for m in r.history for v in m.get("versions", [])[:2]) or "an earlier release"
        text += f" - note: this project once shipped malware ({bad}, {r.history[0]['id']})"
    return text


def print_line(r: Report, width: int) -> None:
    v = r.verdict
    name = f"{r.package} {r.version}"
    print(f"  {c(COLORS.get(v, ''), ICONS.get(v, '?'))} {name:<{width}} "
          f"{c(COLORS.get(v, ''), v.lower().replace('_', ' ')):<{20 if not TTY else 29}} {c(DIM, reason(r))}")
    vulns = (r.advisories or {}).get("vulnerabilities") or []
    if vulns:
        note = f"also: {len(vulns)} known vulnerabilities (e.g. {vulns[0]['id']}) - consider upgrading"
        print(f"    {' ' * width} {c(DIM, note)}")


def print_detail(r: Report) -> None:
    print(f"\n{c(BOLD, r.package)} {r.version}  [{r.verdict}]")
    for m in (r.advisories or {}).get("malicious", []):
        print(f"  !! known malicious: {m['id']}  {m['summary']}")
    for f in r.findings:
        print(f"  !! {f}")
    if r.error:
        print(f"  {r.error}")
    if r.repo:
        print(f"  source: {r.repo} @ " + (f"{r.commit[:12]} (commit named in the signed PyPI attestation)"
                                          if r.commit else str(r.tag)))
    for f in r.files:
        if f.status != "MATCH":
            sc = f" score {f.score:.0f}" if f.score is not None else ""
            print(f"    {f.status:<13} {f.risk:<4} {f.path}{sc}  {f.note}")


def summary(reports: list[Report]) -> str:
    n = {k: 0 for k in ("ok", "bad", "unverified")}
    for r in reports:
        n["bad" if r.verdict in ("MISMATCH", "KNOWN_MALICIOUS") else
          "unverified" if r.verdict == "UNVERIFIED" else "ok"] += 1
    parts = [c(COLORS["MATCH"], f"{n['ok']} verified")]
    parts.append(c(COLORS["MISMATCH"], f"{n['bad']} problem(s)") if n["bad"] else "0 problems")
    if n["unverified"]:
        parts.append(c(COLORS["UNVERIFIED"], f"{n['unverified']} unverified"))
    return " · ".join(parts)


# ---------------------------------------------------------------- subcommands

def cmd_update(_a) -> int:
    from .intel import Cache
    from .rules import status, update_rules
    r = update_rules()
    n = Cache().clear("osv:")
    print(f"rules: {'updated to v' + str(r['version']) if r.get('changed') else r.get('note') or r.get('error')}")
    print(f"advisories: cleared {n} cached results, fresh data on next check")
    print(f"active rules: v{status()['active_version']}")
    return 0 if r.get("ok") else 1


def cmd_stats(_a) -> int:
    from .db import History
    from .intel import Cache
    from .rules import home, status
    print(json.dumps({"version": __version__, "data_dir": str(home()), "rules": status(),
                      "intel_cache": Cache().stats(), "history": History().stats()}, indent=2))
    return 0


def cmd_doctor(_a) -> int:
    from .net import diagnose
    print(json.dumps(diagnose(), indent=2))
    return 0


def cmd_score(a) -> int:
    from .features import extract, suspicion_score
    rc = 0
    for p in a.files:
        f = extract(Path(p).read_bytes())
        s = suspicion_score(f)
        rc |= s >= 40
        hot = {k: v for k, v in f.items() if v and k not in
               ("n_lines", "max_line_len", "entropy", "url_count", "top_level_calls")}
        print(f"{s:5.0f}  {'SUSPICIOUS' if s >= 40 else 'ok':<10} {p}  {hot if a.verbose else ''}")
    return int(rc)


def cmd_setup(a) -> int:
    from .clients import run
    print(("Removing sourcematch from" if a.remove else "Adding sourcematch to") + " your AI assistants...")
    return run(remove=a.remove, dry_run=a.dry_run, only=a.only.split(",") if a.only else None)


def cmd_deep(a) -> int:
    from .sandbox import deep, deep_wheel
    rc = 0
    for target in a.targets:
        if not a.json:
            print(f"Running {target} in a locked-down container (no network, bait secrets)...")
        r = deep_wheel(target) if target.endswith(".whl") else deep(target)
        if a.json:
            print(json.dumps(r, indent=2))
        elif not r.get("ok"):
            print(c(YELLOW, f"  ? {r['package']}: {r['error']}"))
            rc |= 2
        else:
            bad = r["verdict"] == "SUSPICIOUS_BEHAVIOR"
            if bad:
                print(c(RED, f"  ✘ {r['package']}: suspicious behaviour"))
            elif r["verdict"] == "ANALYSIS_INCOMPLETE":
                print(c(YELLOW, f"  ? {r['package']}: analysis incomplete - not a clean result"))
                rc |= 2
            else:
                print(c(GREEN, f"  ✔ {r['package']}: nothing suspicious in install, import or its commands"))
            for e in r["evidence"]:
                print(f"      {e}")
            if r.get("stubbed_modules"):
                print(c(DIM, f"      (missing dependencies were stubbed: {', '.join(r['stubbed_modules'][:6])})"))
            if r.get("import_errors"):
                print(c(DIM, f"      import errors: {'; '.join(r['import_errors'][:2])[:200]}"))
            print(c(DIM, f"      {r['limits']}"))
            rc |= bad
    return rc


def cmd_hook(a) -> int:
    from .hook import main as hook_main
    return hook_main(a.format)


SUBCOMMANDS = {"hook": cmd_hook, "setup": cmd_setup, "update": cmd_update, "stats": cmd_stats, "doctor": cmd_doctor,
               "score": cmd_score, "deep": cmd_deep}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in SUBCOMMANDS:
        ap = argparse.ArgumentParser(prog=f"sourcematch {argv[0]}")
        if argv[0] == "score":
            ap.add_argument("files", nargs="+")
            ap.add_argument("-v", "--verbose", action="store_true")
        if argv[0] == "deep":
            ap.description = ("Run packages inside a locked-down container and report what they do on "
                              "install/import. Needs Docker or Podman; runs nothing without one.")
            ap.add_argument("targets", nargs="+", metavar="PKG|WHEEL", help="name, name==version, or a .whl file")
            ap.add_argument("--json", action="store_true")
        if argv[0] == "hook":
            ap.add_argument("--format", default="claude", choices=["claude", "codex", "gemini", "cursor"])
        if argv[0] == "setup":
            ap.description = ("Add sourcematch to every AI assistant on this computer: Claude Code, Codex, "
                              "Gemini CLI, Cursor, Windsurf, VS Code, Claude Desktop.")
            ap.add_argument("--remove", action="store_true", help="remove it again")
            ap.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
            ap.add_argument("--only", metavar="NAMES", help="comma-separated, e.g. cursor,codex")
        return SUBCOMMANDS[argv[0]](ap.parse_args(argv[1:]))

    ap = argparse.ArgumentParser(
        prog="sourcematch",
        description="Check that the Python packages you install match their source code on GitHub.",
        epilog="With no arguments, checks the project in the current folder.\n"
               "Other commands: setup (add to your AI assistants), deep PKG (watch it run in a container),\n"
               "doctor, stats, update, score FILE",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("packages", nargs="*", help="package or package==version")
    ap.add_argument("-r", "--requirements", metavar="FILE", help="check a requirements file")
    ap.add_argument("--env", nargs="?", const="", metavar="PYTHON",
                    help="check everything installed in the active environment (or the given python)")
    ap.add_argument("-v", "--verbose", action="store_true", help="show file-level details")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--offline", action="store_true", help="skip malware/provenance lookups")
    ap.add_argument("--deps", action="store_true",
                    help="also check every dependency the packages pull in (resolved without running setup.py)")
    ap.add_argument("--wheel", help=argparse.SUPPRESS)
    ap.add_argument("--repo", help=argparse.SUPPRESS)
    ap.add_argument("--tag", help=argparse.SUPPRESS)
    ap.add_argument("--no-db", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--version", action="version", version=f"sourcematch {__version__}")
    a = ap.parse_args(argv)

    source = None
    if a.wheel:
        if not (a.repo and a.tag):
            ap.error("--wheel needs --repo and --tag")
        reports = [check_local(Path(a.wheel), a.repo, a.tag)]
    else:
        specs = list(a.packages)
        if a.requirements:
            specs += parse_requirements(Path(a.requirements).read_text())
            source = a.requirements
        if a.env is not None:
            specs += installed_packages(a.env or None)
            source = "installed packages"
        if not specs:
            source, specs = find_project_deps(".")
            if not specs:
                ap.print_help()
                print("\nNo .venv, requirements.txt or pyproject.toml here - name packages to check.")
                return 2
        if a.deps:
            from .core import resolve_dependencies
            asked = len(specs)
            specs, problems = resolve_dependencies(specs)
            for p in problems:
                print(c(COLORS["UNVERIFIED"], f"note: {p}"), file=sys.stderr)
            if not a.json:
                print(f"Resolved {asked} package(s) to {len(specs)} including dependencies.")
        if not a.json:
            print(f"Checking {len(specs)} package(s){f' from {source}' if source else ''}...")
        from .rules import home
        reports = scan(specs, use_intel=not a.offline, db_path=None if a.no_db else str(home() / "history.db"))

    if a.json:
        print(json.dumps([report_dict(r) for r in reports], indent=2))
    else:
        order = {"KNOWN_MALICIOUS": 0, "MISMATCH": 1, "UNVERIFIED": 2, "MINOR_DIFFS": 3, "MATCH": 4}
        reports.sort(key=lambda r: (order.get(r.verdict, 9), r.package.lower()))
        width = max(len(f"{r.package} {r.version}") for r in reports)
        for r in reports:
            print_line(r, width)
        if a.verbose:
            for r in reports:
                print_detail(r)
        print(f"\n{summary(reports)}")
        if any(r.verdict == "UNVERIFIED" for r in reports):
            print(c(DIM, "unverified = couldn't be checked (no source repo/tag/attestation, or compiled). Not proof of safety."))
        failed = {(r.advisories or {}).get("error") for r in reports
                  if r.advisories and not r.advisories.get("ok", True)}
        if failed:
            print(c(COLORS["UNVERIFIED"], "warning: the malware database (OSV.dev) couldn't be reached, so known-malware "
                    "checks were skipped. Run `sourcematch doctor`."))
    from .policy import exception_for, load
    pol = load(".")
    for n in pol.notes:
        print(c(COLORS["UNVERIFIED"], f"policy: {n}"), file=sys.stderr)
    blocked = [r for r in reports if r.verdict == "KNOWN_MALICIOUS"
               or (r.verdict == "MISMATCH" and not exception_for(pol, r))]
    if pol.strict:  # strict: anything not verified fails the run (useful in CI)
        blocked += [r for r in reports if r.verdict == "UNVERIFIED" and not exception_for(pol, r)]
        blocked += [r for r in reports if r.advisories and not r.advisories.get("ok", True)]
        blocked += [r for r in reports if r.other_builds and r.verdict in ("MATCH", "MINOR_DIFFS")
                    and not exception_for(pol, r)]
        if blocked and not a.json:
            print(c(COLORS["MISMATCH"], f"strict policy: failing because {len(set(map(id, blocked)))} "
                    "package(s) are blocked or unverified"))
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
