"""
sourcematch command line.

    sourcematch requests flask==3.1.3          check packages (latest or pinned)
    sourcematch -r requirements.txt            check a whole requirements file
    sourcematch --wheel x.whl --repo URL --tag v1.2   check a local wheel
    sourcematch score suspicious.py            score a single file's code
    sourcematch update                         refresh rules + live intel cache
    sourcematch stats                          scan history + source status
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import Report, check_local, parse_requirements, report_dict, scan

COLORS = {"MATCH": "\033[32m", "MINOR_DIFFS": "\033[33m", "MISMATCH": "\033[31m",
          "KNOWN_MALICIOUS": "\033[41;97m", "ERROR": "\033[35m"}
RESET = "\033[0m"


def print_report(r: Report, verbose: bool) -> None:
    color = COLORS.get(r.verdict, "") if sys.stdout.isatty() else ""
    reset = RESET if color else ""
    print(f"{color}[{r.verdict}]{reset} {r.package}=={r.version}")
    adv = r.advisories or {}
    for m in adv.get("malicious", []):
        print(f"    !! known malicious: {m['id']}  {m['summary']}")
    if adv.get("vulnerabilities"):
        ids = ", ".join(v["id"] for v in adv["vulnerabilities"][:5])
        more = len(adv["vulnerabilities"]) - 5
        print(f"    vulns: {ids}{f' (+{more} more)' if more > 0 else ''}")
    if adv and not adv.get("ok", True):
        print(f"    (intel: {adv['error']})")
    for f in r.findings:
        print(f"    !! {f}")
    if r.error:
        print(f"    error: {r.error}")
        return
    if r.verdict == "KNOWN_MALICIOUS":
        return
    prov = r.provenance or {}
    if prov.get("ok"):
        if prov.get("attested"):
            p = prov["publishers"][0]
            print(f"    provenance: signed, built by {p.get('kind')} {p.get('repository')} ({p.get('workflow')})")
        else:
            print("    provenance: none (not published with attestations)")
    print(f"    wheel: {r.wheel}\n    repo:  {r.repo} @ {r.tag}")
    print("    " + ", ".join(f"{k}={v}" for k, v in sorted(r.counts().items())))
    for f in r.files:
        if verbose or f.status != "MATCH":
            src = f" <- {f.source_path}" if f.source_path and f.source_path != f.path else ""
            note = f"  ({f.note})" if f.note else ""
            sc = f" [score {f.score:.0f}]" if f.score is not None else ""
            print(f"      {f.status:<13} {f.risk:<4} {f.path}{src}{sc}{note}")


def cmd_update(_args) -> int:
    from .intel import Cache
    from .rules import update_rules
    r = update_rules()
    print(f"rules: {json.dumps(r)}")
    n = Cache().clear("osv:")
    print(f"intel: cleared {n} cached OSV results (re-fetched fresh on next scan)")
    return 0 if r.get("ok") else 1


def cmd_stats(_args) -> int:
    from .db import History
    from .intel import Cache
    from .rules import home, status
    print(json.dumps({"version": __version__, "data_dir": str(home()), "rules": status(),
                      "intel_cache": Cache().stats(), "history": History().stats()}, indent=2))
    return 0


def cmd_score(args) -> int:
    from .features import extract, suspicion_score
    rc = 0
    for p in args.files:
        f = extract(Path(p).read_bytes())
        s = suspicion_score(f)
        rc |= s >= 40
        hot = {k: v for k, v in f.items() if v and k not in
               ("n_lines", "max_line_len", "entropy", "url_count", "top_level_calls")}
        print(f"{s:5.0f}  {'SUSPICIOUS' if s >= 40 else 'ok':<10} {p}  {hot if args.verbose else ''}")
    return int(rc)


def cmd_doctor(_args) -> int:
    from .net import diagnose
    print(json.dumps(diagnose(), indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    sub = {"update": cmd_update, "stats": cmd_stats, "score": cmd_score, "doctor": cmd_doctor}
    if argv and argv[0] in sub:
        ap = argparse.ArgumentParser(prog=f"sourcematch {argv[0]}")
        if argv[0] == "score":
            ap.add_argument("files", nargs="+")
            ap.add_argument("-v", "--verbose", action="store_true")
        return sub[argv[0]](ap.parse_args(argv[1:]))

    ap = argparse.ArgumentParser(prog="sourcematch",
                                 description="Check that PyPI releases match their GitHub source.",
                                 epilog="subcommands: update | stats | doctor | score FILE...")
    ap.add_argument("packages", nargs="*", help="name or name==version")
    ap.add_argument("-r", "--requirements", help="requirements.txt to check")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("-v", "--verbose", action="store_true", help="also list matching files")
    ap.add_argument("--offline", action="store_true", help="skip OSV / provenance lookups")
    ap.add_argument("--no-db", action="store_true", help="don't save to scan history")
    ap.add_argument("--wheel", help="check a local .whl instead of downloading")
    ap.add_argument("--repo", help="GitHub repo URL (with --wheel)")
    ap.add_argument("--tag", help="git tag (with --wheel)")
    ap.add_argument("--version", action="version", version=f"sourcematch {__version__}")
    a = ap.parse_args(argv)

    if a.wheel:
        if not (a.repo and a.tag):
            ap.error("--wheel needs --repo and --tag")
        reports = [check_local(Path(a.wheel), a.repo, a.tag)]
    else:
        specs = list(a.packages)
        if a.requirements:
            specs += parse_requirements(Path(a.requirements).read_text())
        if not specs:
            ap.error("give packages, -r requirements.txt, or --wheel")
        from .rules import home
        reports = scan(specs, use_intel=not a.offline, db_path=None if a.no_db else str(home() / "history.db"))

    if a.json:
        print(json.dumps([report_dict(r) for r in reports], indent=2))
    else:
        for r in reports:
            print_report(r, a.verbose)
    return 1 if any(r.verdict in ("MISMATCH", "KNOWN_MALICIOUS") for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
