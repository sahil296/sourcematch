"""
rules.py - detection rules as DATA, updatable without shipping new code.

Order of precedence:
  1. ~/.sourcematch/rules.json  (downloaded by `sourcematch update`) if valid AND newer
  2. bundled rules.json          (always present, always the fallback)

Remote rules can only change pattern lists - never code. Every update is
schema-checked and every regex compiled before it is accepted.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
import urllib.request
from importlib.resources import files
from pathlib import Path

from . import net

DEFAULT_RULES_URL = os.environ.get(
    "SOURCEMATCH_RULES_URL",
    "https://raw.githubusercontent.com/sahil296/sourcematch/main/src/sourcematch/rules.json",
)
LIST_KEYS = ("shell_calls", "net_calls", "fetch_calls", "tracked_ctors", "net_modules",
             "obf_modules", "safe_builtins")
REGEX_KEYS = ("sensitive_patterns", "exfil_host_patterns", "downloader_patterns", "persist_patterns")
MAX_BYTES = 512 * 1024


def home() -> Path:
    p = Path(os.environ.get("SOURCEMATCH_HOME", Path.home() / ".sourcematch"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def validate(d: dict) -> list[str]:
    """Return a list of problems (empty = valid)."""
    errs = []
    if not isinstance(d, dict):
        return ["rules must be a JSON object"]
    if not isinstance(d.get("version"), int) or d["version"] < 1:
        errs.append("version must be a positive integer")
    for k in LIST_KEYS:
        v = d.get(k)
        if not (isinstance(v, list) and v and all(isinstance(x, str) and x for x in v)):
            errs.append(f"{k} must be a non-empty list of strings")
    aa = d.get("address_arg")
    if not (isinstance(aa, dict) and all(isinstance(k, str) and isinstance(v, int) and v >= 0
                                         for k, v in aa.items())):
        errs.append("address_arg must map call names to argument positions")
    for k in REGEX_KEYS:
        v = d.get(k)
        if not (isinstance(v, list) and v and all(isinstance(x, str) for x in v)):
            errs.append(f"{k} must be a non-empty list of regex strings")
            continue
        for pat in v:
            try:
                rx = re.compile(pat, re.I)
            except re.error as e:
                errs.append(f"{k}: bad regex {pat[:40]!r}: {e}")
                continue
            if rx.search(""):  # would match everything -> flags every file
                errs.append(f"{k}: regex {pat[:40]!r} matches the empty string")
    return errs


def bundled() -> dict:
    return json.loads(files("sourcematch").joinpath("rules.json").read_text())


def load_rules() -> dict:
    base = bundled()
    user = home() / "rules.json"
    if user.exists():
        try:
            d = json.loads(user.read_text())
            if not validate(d) and d["version"] > base["version"]:
                return d
        except (OSError, ValueError):
            pass  # corrupt local copy: fall back to bundled, never crash a scan
    return base


def status() -> dict:
    active = load_rules()
    return {"active_version": active["version"], "active_updated": active.get("updated"),
            "bundled_version": bundled()["version"], "source": DEFAULT_RULES_URL}


_auto_lock = threading.Lock()
AUTO_UPDATE_EVERY = 24 * 3600


def auto_update(max_age: float = AUTO_UPDATE_EVERY) -> dict | None:
    """Check for newer rules at most once a day. Quiet, quick (5 s cap) and never raises:
    an offline laptop just keeps using the rules it has.
    Opt out with SOURCEMATCH_NO_AUTOUPDATE=1."""
    if os.environ.get("SOURCEMATCH_NO_AUTOUPDATE"):
        return None
    with _auto_lock:
        state_file = home() / "state.json"
        try:
            state = json.loads(state_file.read_text())
        except (OSError, ValueError):
            state = {}
        if time.time() - state.get("rules_checked_at", 0) < max_age:
            return None
        state["rules_checked_at"] = time.time()  # record the attempt even if it fails
        try:
            state_file.write_text(json.dumps(state))
        except OSError:
            pass
        try:
            r = update_rules(timeout=5)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        if r.get("changed"):
            from . import features
            features.reload()
        return r


def update_rules(url: str = DEFAULT_RULES_URL, timeout: int = 20) -> dict:
    if not url.startswith("https://"):
        return {"ok": False, "error": "rules URL must be https"}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sourcematch"})
        with net.urlopen(req, timeout=timeout) as r:
            raw = r.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return {"ok": False, "error": "rules file too large"}
        d = json.loads(raw)
    except Exception as e:  # network / JSON
        return {"ok": False, "error": f"could not fetch rules: {e}"}
    errs = validate(d)
    if errs:
        return {"ok": False, "error": "remote rules rejected", "problems": errs[:5]}
    current = load_rules()["version"]
    if d["version"] <= current:
        return {"ok": True, "changed": False, "version": current, "note": "already up to date"}
    fd, tmp = tempfile.mkstemp(dir=home(), suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=2)
    os.replace(tmp, home() / "rules.json")  # atomic
    from . import features
    features.reload()  # live: the very next check uses the new rules
    return {"ok": True, "changed": True, "version": d["version"], "previous": current}
