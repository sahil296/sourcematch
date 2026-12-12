"""What to do with a verdict: the policy layer, kept separate from detection.

Modes
  balanced (default)  block known malware and source mismatches; warn about everything uncertain
  strict              also block anything that couldn't be verified: unverified packages, installs from
                      URLs/other indexes/unparseable commands, malware-database outages, and
                      sourcematch's own errors or timeouts (fail closed)

Where it comes from (later wins, but a project can only make things stricter):
  1. ~/.sourcematch/policy.json   {"mode": "strict", "allow": [{"package": "x", "version": "1.2",
                                    "until": "2027-01-31", "reason": "vendored fork, reviewed"}]}
  2. SOURCEMATCH_POLICY=strict|balanced  (environment)
  3. .sourcematch.json in the project or a parent folder: only {"mode": "strict"} is honoured.
     Exceptions there are ignored, because an AI agent can write files in the project.

A broken policy file never weakens protection: sourcematch falls back to strict and says why.
Exceptions never cover known malware.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

MODES = ("balanced", "strict")


@dataclass
class Policy:
    mode: str = "balanced"
    allow: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)   # problems found while loading
    sources: list[str] = field(default_factory=list)

    @property
    def strict(self) -> bool:
        return self.mode == "strict"


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _valid_rule(r) -> str | None:
    if not isinstance(r, dict) or not isinstance(r.get("package"), str) or not r["package"].strip():
        return "each allow entry needs a \"package\""
    if "version" in r and not isinstance(r["version"], str):
        return "\"version\" must be a string"
    if "until" in r:
        try:
            _dt.date.fromisoformat(str(r["until"]))
        except ValueError:
            return f"bad \"until\" date {r['until']!r} (use YYYY-MM-DD)"
    return None


def load(cwd: str | None = None, home: Path | None = None) -> Policy:
    from .rules import home as default_home
    p = Policy()
    user = (home or default_home()) / "policy.json"
    if user.exists():
        p.sources.append(str(user))
        try:
            data = json.loads(user.read_text())
            if not isinstance(data, dict):
                raise ValueError("top level must be an object")
            mode = data.get("mode", "balanced")
            if mode not in MODES:
                raise ValueError(f"mode must be one of {MODES}, not {mode!r}")
            rules = data.get("allow", [])
            if not isinstance(rules, list):
                raise ValueError("\"allow\" must be a list")
            for r in rules:
                err = _valid_rule(r)
                if err:
                    raise ValueError(err)
            p.mode, p.allow = mode, rules
        except (ValueError, OSError) as e:
            p.mode, p.allow = "strict", []
            p.notes.append(f"{user} is invalid ({e}); using strict mode with no exceptions until it's fixed")
    env = os.environ.get("SOURCEMATCH_POLICY", "").strip().lower()
    if env:
        p.sources.append("SOURCEMATCH_POLICY")
        if env in MODES:
            p.mode = env
        else:
            p.mode = "strict"
            p.notes.append(f"SOURCEMATCH_POLICY={env!r} isn't balanced/strict; using strict")
    folder = Path(cwd or ".").resolve()
    for d in [folder, *folder.parents]:
        f = d / ".sourcematch.json"
        if f.is_file():
            p.sources.append(str(f))
            try:
                data = json.loads(f.read_text())
                if isinstance(data, dict) and data.get("mode") == "strict":
                    p.mode = "strict"
                if isinstance(data, dict) and data.get("allow"):
                    p.notes.append(f"exceptions in {f} were ignored: put them in ~/.sourcematch/policy.json "
                                   "(project files can only make the policy stricter)")
            except (ValueError, OSError):
                p.mode = "strict"
                p.notes.append(f"{f} is invalid JSON; using strict")
            break
    return p


def exception_for(policy: Policy, report, today: _dt.date | None = None) -> dict | None:
    """The allow rule covering this report, if any. Never applies to known malware."""
    if report.verdict == "KNOWN_MALICIOUS":
        return None
    today = today or _dt.date.today()
    for r in policy.allow:
        if _norm(r["package"]) != _norm(report.package):
            continue
        if r.get("version") and r["version"] != report.version:
            continue
        if r.get("until") and _dt.date.fromisoformat(str(r["until"])) < today:
            continue
        return r
    return None


# ---------------------------------------------------------------- audit log

def audit(entry: dict, home: Path | None = None) -> None:
    """Append one decision to ~/.sourcematch/audit.jsonl (rotated at 5 MB). Never raises."""
    try:
        from .rules import home as default_home
        f = (home or default_home()) / "audit.jsonl"
        f.parent.mkdir(parents=True, exist_ok=True)
        if f.exists() and f.stat().st_size > 5_000_000:
            os.replace(f, f.with_suffix(".jsonl.1"))
        entry = {"ts": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"), **entry}
        with open(f, "a") as fh:
            fh.write(json.dumps(entry) + "\n")
    except Exception:
        pass
