"""
hook.py - check packages automatically before an AI agent installs them.

Claude Code runs `sourcematch hook` before each shell command (PreToolUse). It reads the
command, finds Python package installs (pip, uv, poetry, pipx, uvx, -r files), checks them,
and blocks the install if a package is known malware or doesn't match its source.

Fails open: if sourcematch itself breaks or is slow, the install goes ahead with a warning -
a guard that blocks on its own bugs gets switched off.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path

# options that take a value (so the value isn't mistaken for a package)
VALUE_OPTS = {
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-c", "--constraint",
    "-t", "--target", "--prefix", "--root", "--python", "-p", "--group", "-G", "--source",
    "--platform", "--python-version", "--implementation", "--abi", "--src", "--cache-dir",
    "--log", "--progress-bar", "--trusted-host", "--proxy", "--retries", "--timeout",
    "--index", "--default-index", "--with", "--optional", "--extra", "--editable-mode",
    "--config-settings", "-C", "--report", "--global-option", "--install-option",
}
SEPARATORS = {"&&", "||", ";", "|", "&"}


def _segments(command: str) -> list[list[str]]:
    """Split a shell command into simple commands: `cd x && pip install y` -> [[cd, x], [pip, install, y]]."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";&|")
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return []
    out, cur = [], []
    for t in tokens:
        if t in SEPARATORS or set(t) <= set(";&|"):
            if cur:
                out.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        out.append(cur)
    return out


def _strip_prefix(argv: list[str]) -> list[str]:
    """Drop env assignments, sudo, and `python -m` so `sudo FOO=1 python3 -m pip install x` -> pip install x."""
    while argv and (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", argv[0]) or argv[0] in ("sudo", "command", "exec")):
        argv = argv[1:]
    if len(argv) >= 3 and re.fullmatch(r"(.*/)?python(\d(\.\d+)?)?", argv[0]) and argv[1] == "-m":
        argv = argv[2:]
    if argv:
        argv = [Path(argv[0]).name] + argv[1:]
    return argv


def _install_args(argv: list[str]) -> list[str] | None:
    """If argv installs Python packages, return the arguments after the install verb."""
    argv = _strip_prefix(argv)
    if not argv:
        return None
    tool = argv[0]
    if re.fullmatch(r"pip(\d(\.\d+)?)?", tool) and len(argv) > 1 and argv[1] == "install":
        return argv[2:]
    if tool == "uv" and argv[1:3] == ["pip", "install"]:
        return argv[3:]
    if tool == "uv" and argv[1:2] == ["add"]:
        return argv[2:]
    if tool == "uv" and argv[1:3] == ["tool", "install"]:
        return argv[3:]
    if tool == "poetry" and argv[1:2] == ["add"]:
        return argv[2:]
    if tool == "pipx" and argv[1:2] in (["install"], ["run"]):
        return argv[2:]
    if tool in ("uvx",) or (tool == "uv" and argv[1:3] == ["tool", "run"]):
        rest = argv[1:] if tool == "uvx" else argv[3:]
        return _uvx_packages(rest)
    return None


def _uvx_packages(rest: list[str]) -> list[str]:
    """uvx runs a tool straight from PyPI: `uvx ruff`, `uvx --from black black .`,
    `uvx --with rich pkg`, `uvx pkg@1.2`. The package is --from if given, else the tool name."""
    source, extras, tool, i = None, [], None, 0
    while i < len(rest):
        a = rest[i]
        if a in ("--from", "--with"):
            if i + 1 < len(rest):
                (extras.append(rest[i + 1]) if a == "--with" else None)
                source = rest[i + 1] if a == "--from" else source
            i += 2
        elif a.startswith(("--from=", "--with=")):
            key, val = a.split("=", 1)
            source = val if key == "--from" else source
            if key == "--with":
                extras.append(val)
            i += 1
        elif a.startswith("-"):
            i += 2 if a in VALUE_OPTS else 1
        else:
            tool = a
            break
    pkgs = [p for p in [source or tool, *extras] if p]
    return [re.sub(r"^([A-Za-z0-9._-]+)@([\w.!+-]+)$", r"\1==\2", p) for p in pkgs]


def find_installs(command: str, cwd: str | None = None) -> tuple[list[str], list[str]]:
    """Return (package specs to check, things we can't check such as URLs and local paths)."""
    from .core import parse_requirements
    specs: list[str] = []
    skipped: list[str] = []
    for seg in _segments(command):
        args = _install_args(seg)
        if args is None:
            continue
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-r", "--requirement", "--requirements"):
                if i + 1 < len(args):
                    path = Path(cwd or ".", args[i + 1]).expanduser()
                    try:
                        specs += parse_requirements(path.read_text())
                    except OSError:
                        skipped.append(args[i + 1])
                i += 2
                continue
            if a in ("-e", "--editable"):
                if i + 1 < len(args):
                    skipped.append(args[i + 1])
                i += 2
                continue
            if a in VALUE_OPTS:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            if re.match(r"(git\+|https?://|file:|\.|/|~)", a) or a.endswith((".whl", ".tar.gz", ".zip")):
                skipped.append(a)
            else:
                parsed = parse_requirements(a)
                if parsed:
                    specs += parsed
            i += 1
    return list(dict.fromkeys(specs)), skipped


def decide(reports) -> dict | None:
    """Claude Code hook output for a set of reports (None = nothing to say)."""
    bad = [r for r in reports if r.verdict in ("KNOWN_MALICIOUS", "MISMATCH")]
    unverified = [r for r in reports if r.verdict == "UNVERIFIED"]
    ok = [r for r in reports if r.verdict in ("MATCH", "MINOR_DIFFS")]

    def why(r) -> str:
        adv = r.advisories or {}
        if r.verdict == "KNOWN_MALICIOUS":
            m = adv["malicious"][0]
            return f"{r.package} {r.version}: known malware ({m['id']}: {m['summary'][:90]})"
        if r.findings:
            return f"{r.package} {r.version}: {r.findings[0]}"
        files = [f.path for f in r.files if f.risk == "high"][:3]
        return f"{r.package} {r.version}: release contains code not in its GitHub source ({', '.join(files)})"

    if bad:
        lines = "; ".join(why(r) for r in bad)
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"sourcematch blocked this install. {lines}. Do not retry it or work around this check. "
                    "Tell the user what was found; if the name looks like a typo of a popular package, "
                    "suggest the real one."),
            },
            "systemMessage": f"🛑 sourcematch blocked an install: {lines}",
        }
    parts = []
    hist = [r for r in reports if r.history and r.verdict in ("MATCH", "MINOR_DIFFS", "UNVERIFIED")]
    if hist:
        parts.append("past malware in " + ", ".join(
            f"{r.package} (earlier release {', '.join(r.history[0].get('versions', [])[:2]) or '?'}, "
            f"{r.history[0]['id']}; this version is clean)" for r in hist[:3]))
    if any(r.advisories and not r.advisories.get("ok", True) for r in reports):
        parts.append("malware database unreachable, so known-malware checks were skipped")
    if ok:
        parts.append(f"{len(ok)} verified")
    if unverified:
        names = ", ".join(f"{r.package} ({(r.error or 'unverified').split(' (')[0]})" for r in unverified[:4])
        parts.append(f"{len(unverified)} unverified: {names}")
    if not parts:
        return None
    msg = "sourcematch: " + "; ".join(parts)
    clean = not unverified and not hist and not any(
        r.advisories and not r.advisories.get("ok", True) for r in reports)
    out = {"systemMessage": ("✔ " if clean else "⚠ ") + msg}
    if unverified or hist:
        out["hookSpecificOutput"] = {
            "hookEventName": "PreToolUse",
            "additionalContext": msg + ". Unverified means it could not be checked, not that it is safe. "
                                       "Mention these notes to the user.",
        }
    return out


FORMATS = ("claude", "codex", "gemini", "cursor")


def read_event(event: dict, fmt: str) -> tuple[str | None, str | None]:
    """(command, cwd) from each assistant's hook input, or (None, None) if not a shell call."""
    if fmt == "cursor":  # beforeShellExecution: command at the top level
        roots = event.get("workspace_roots") or []
        return event.get("command"), event.get("cwd") or (roots[0] if roots else None)
    tool = event.get("tool_name")
    shell_tools = {"gemini": ("run_shell_command", "Shell"), "claude": ("Bash", "PowerShell"),
                   "codex": ("Bash", "shell", "local_shell")}[fmt]
    if tool is not None and tool not in shell_tools:
        return None, None
    return (event.get("tool_input") or {}).get("command"), event.get("cwd")


def render(out: dict | None, fmt: str) -> dict | None:
    """Translate the Claude-style decision into each assistant's output format."""
    if fmt in ("claude", "codex"):
        return out
    hso = (out or {}).get("hookSpecificOutput", {})
    deny = hso.get("permissionDecision") == "deny"
    msg = (out or {}).get("systemMessage")
    if fmt == "gemini":
        if deny:
            return {"decision": "deny", "reason": hso["permissionDecisionReason"], "systemMessage": msg}
        return {"decision": "allow", "systemMessage": msg} if msg else None
    # cursor: always answer explicitly - a missing/invalid answer is treated as "allow" anyway,
    # but an explicit decision keeps behaviour predictable
    if deny:
        return {"permission": "deny", "user_message": msg, "agent_message": hso["permissionDecisionReason"]}
    reply = {"permission": "allow"}
    if msg:
        reply["user_message"] = msg
    if hso.get("additionalContext"):
        reply["agent_message"] = hso["additionalContext"]
    return reply


def main(fmt: str = "claude") -> int:
    if fmt not in FORMATS:
        fmt = "claude"
    if os.environ.get("SOURCEMATCH_HOOK", "").lower() in ("0", "off", "false"):
        _emit(render(None, fmt))
        return 0
    try:
        event = json.loads(sys.stdin.read() or "{}")
        command, cwd = read_event(event, fmt)
        specs, _skipped = find_installs(command or "", cwd)
        if not specs:
            _emit(render(None, fmt))
            return 0
        from .core import scan
        from .rules import home
        reports = scan(specs[:40], db_path=str(home() / "history.db"))
        _emit(render(decide(reports), fmt))
        return 0
    except Exception as e:  # fail open, but say so
        _emit(render({"systemMessage": f"⚠ sourcematch couldn't check this install ({type(e).__name__}: {e})"}, fmt))
        return 0


def _emit(out: dict | None) -> None:
    if out:
        print(json.dumps(out))  # always json.dumps: hand-built JSON is how hooks silently fail open
