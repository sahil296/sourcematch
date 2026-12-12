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


# Commands that just run another command: `timeout 60 pip install x`, `env A=1 pip install x`...
WRAPPERS = {"sudo", "doas", "command", "exec", "env", "nohup", "time", "nice", "ionice", "stdbuf", "timeout",
            "caffeinate", "chronic", "unbuffer"}
WRAPPER_VALUE_OPTS = {"-n", "-u", "-g", "-C", "-s", "-k", "-c", "-o", "-e", "-i"}  # e.g. nice -n 5, sudo -u x
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "busybox"}
INDEX_ENV = ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL",
             "UV_INDEX", "UV_DEFAULT_INDEX", "UV_FIND_LINKS", "POETRY_REPOSITORIES")
INDEX_OPTS = {"-i", "--index-url", "--extra-index-url", "--index", "--default-index", "-f", "--find-links",
              "--source"}
PYPI = re.compile(r"^https://(pypi\.org/simple|files\.pythonhosted\.org)/?", re.I)


def _strip_prefix(argv: list[str], env: dict | None = None) -> list[str]:
    """Drop env assignments, wrappers and `python -m`: `sudo FOO=1 timeout 9 python3 -m pip install x`
    -> pip install x. Assignments are collected into `env` (PIP_INDEX_URL=... matters)."""
    while argv:
        a = argv[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", a):
            if env is not None:
                k, v = a.split("=", 1)
                env[k] = v
            argv = argv[1:]
        elif Path(a).name in WRAPPERS:
            name, argv = Path(a).name, argv[1:]
            while argv and argv[0].startswith("-") and argv[0] != "--":
                argv = argv[2:] if argv[0] in WRAPPER_VALUE_OPTS else argv[1:]
            if argv and argv[0] == "--":
                argv = argv[1:]
            if name == "timeout" and argv and re.fullmatch(r"[\d.]+[smhd]?", argv[0]):
                argv = argv[1:]
        else:
            break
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


class InstallPlan:
    """What a shell command would install, and what about it we can't check."""

    def __init__(self) -> None:
        self.specs: list[str] = []      # PyPI packages to check
        self.skipped: list[str] = []    # URLs, VCS, local paths: installed but not checkable here
        self.concerns: list[str] = []   # reasons this install can't be fully trusted
        self.installs = False           # did we see any install at all?
        self.locked: set[str] = set()   # exact pins from a lockfile: complete already, no resolving


SYNC_COMMANDS = {("uv", "sync"), ("uv", "pip", "sync"), ("pip-sync",), ("poetry", "install"), ("poetry", "sync"),
                 ("pdm", "install"), ("pdm", "sync"), ("pipenv", "install"), ("pipenv", "sync")}
INTERPRETERS = re.compile(r"(python[\d.]*|node|perl|ruby|php)$")
LOOKS_LIKE_INSTALL = re.compile(r"\b(pip[\d.]*|uv|poetry|pdm|pipx|pipenv)\b[\s'\",\]\)]+(install|add|sync)\b")


def _expand(seg: list[str], env: dict) -> list[list[str]] | None:
    """`bash -c "pip install x"` / `eval "..."` -> the inner commands; None if seg isn't a wrapper shell."""
    argv = _strip_prefix(seg, env)
    if not argv:
        return None
    if argv[0] in SHELLS:
        for i, a in enumerate(argv[1:], 1):
            if re.fullmatch(r"-[a-z]*c[a-z]*", a) and i + 1 < len(argv):
                return _segments(argv[i + 1])
        return None
    if argv[0] == "eval":
        return _segments(" ".join(argv[1:]))
    return None


def analyze(command: str, cwd: str | None = None, depth: int = 0, plan: InstallPlan | None = None) -> InstallPlan:
    """Work out every Python package install in a shell command, including ones hidden behind
    `bash -c`, `eval`, `env`/`timeout` wrappers, lockfile sync commands and alternate indexes."""
    from .core import parse_requirements
    plan = plan or InstallPlan()
    specs, skipped = plan.specs, plan.skipped
    for seg in _segments(command):
        env: dict = {}
        inner = _expand(seg, env) if depth < 4 else None
        if inner is not None:
            for sub in inner:
                analyze(shlex.join(sub), cwd, depth + 1, plan)
            continue
        argv = _strip_prefix(seg, env)
        if not argv:
            continue
        for k in INDEX_ENV:
            if k in env and not PYPI.match(env[k]):
                plan.concerns.append(f"{k}={env[k]} - packages may not come from PyPI, so the PyPI check "
                                     "doesn't cover what gets installed")
        if argv[0] == "xargs" and LOOKS_LIKE_INSTALL.search(" ".join(argv)):
            plan.installs = True
            plan.concerns.append("package names come from xargs input, so they can't be checked")
            continue
        if INTERPRETERS.match(argv[0]) and "-c" in argv and LOOKS_LIKE_INSTALL.search(" ".join(argv)):
            plan.installs = True
            plan.concerns.append(f"{argv[0]} -c runs an install that can't be parsed or checked")
            continue
        if any(tuple(argv[:len(c)]) == c for c in SYNC_COMMANDS):
            plan.installs = True
            files = [a for a in argv[1:] if not a.startswith("-") and a not in ("pip", "sync", "install")]
            _project_specs(plan, cwd, files)
            continue
        args = _install_args(seg)
        if args is None:
            continue
        plan.installs = True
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
                    target = args[i + 1]
                    skipped.append(target)
                    local = Path(cwd or ".", target).expanduser()
                    if not re.match(r"(git\+|https?://)", target) and (local / "pyproject.toml").exists():
                        _project_specs(plan, str(local), [])  # the project's own dependencies still get installed
                    elif re.match(r"(git\+|https?://)", target):
                        plan.concerns.append(f"{target} is installed from a URL/VCS, which can't be checked")
                i += 2
                continue
            opt, _, inline = a.partition("=")
            if opt in INDEX_OPTS:
                url = inline or (args[i + 1] if i + 1 < len(args) else "")
                if url and not PYPI.match(url):
                    plan.concerns.append(f"{opt} {url} - packages may not come from PyPI, so the PyPI check "
                                         "doesn't cover what gets installed")
                i += 1 if inline else 2
                continue
            if a in VALUE_OPTS:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            if a in (".", "./") or (re.match(r"(\.|/|~)", a) and Path(cwd or ".", a).expanduser().is_dir()
                                    and (Path(cwd or ".", a).expanduser() / "pyproject.toml").exists()):
                skipped.append(a)
                _project_specs(plan, str(Path(cwd or ".", a).expanduser()), [])  # its declared dependencies
            elif re.match(r"(git\+|https?://|file:|\.|/|~)", a) or a.endswith((".whl", ".tar.gz", ".zip")):
                skipped.append(a)
                plan.concerns.append(f"{a} is installed from a URL/VCS/local file, which can't be checked "
                                     "against PyPI (for a wheel file: `sourcematch deep FILE`)")
            else:
                parsed = parse_requirements(a)
                if parsed:
                    specs += parsed
            i += 1
    plan.specs[:] = list(dict.fromkeys(specs))
    plan.concerns[:] = list(dict.fromkeys(plan.concerns))
    return plan


def find_installs(command: str, cwd: str | None = None) -> tuple[list[str], list[str]]:
    """Return (package specs to check, things we can't check such as URLs and local paths)."""
    plan = analyze(command, cwd)
    return plan.specs, plan.skipped


LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml")


def lock_specs(folder: Path) -> tuple[str | None, list[str], list[str]]:
    """Exact pins from a lockfile: (lockfile name, specs, concerns). Lockfiles are machine-written
    TOML with one [[package]] table each, so a small parser is enough (and works on Python 3.10)."""
    for name in LOCKFILES:
        f = folder / name
        if not f.is_file():
            continue
        specs, concerns = [], []
        for block in re.split(r"^\[\[packages?\]\]\s*$", f.read_text(errors="replace"), flags=re.M)[1:]:
            block = re.split(r"^\[\[(?!package)", block, flags=re.M)[0]
            n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
            v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
            if not n:
                continue
            if re.search(r"(editable|virtual|directory|path)\s*=", block):
                continue  # the project itself or a local path
            m = re.search(r'(?:registry|url)\s*=\s*"([^"]+)"', block)
            if m and m.group(1).startswith("http") and not PYPI.match(m.group(1)) and "pypi.org" not in m.group(1):
                concerns.append(f"{n.group(1)} comes from {m.group(1)} (not PyPI)")
                continue
            if re.search(r'git\s*=|type\s*=\s*"git"', block):
                concerns.append(f"{n.group(1)} comes from a git repository (not PyPI)")
                continue
            specs.append(f"{n.group(1)}=={v.group(1)}" if v else n.group(1))
        return name, specs, concerns
    return None, [], []


def _project_specs(plan: InstallPlan, cwd: str | None, files: list[str]) -> None:
    """Dependencies a sync/project install will pull in: lockfile first, else requirements/pyproject."""
    from .core import parse_pyproject, parse_requirements
    folder = Path(cwd or ".")
    for f in files:  # e.g. `uv pip sync requirements.lock`
        try:
            plan.specs += parse_requirements((folder / f).read_text())
        except OSError:
            plan.concerns.append(f"couldn't read {f}")
    if files:
        return
    name, specs, concerns = lock_specs(folder)
    plan.locked.update(specs)
    if name is None:
        if (folder / "requirements.txt").is_file():
            specs = parse_requirements((folder / "requirements.txt").read_text())
        elif (folder / "pyproject.toml").is_file():
            specs = parse_pyproject((folder / "pyproject.toml").read_text())
            if specs:
                concerns = ["no lockfile, so the versions checked may differ from what the resolver installs"]
        else:
            concerns = ["couldn't find the project's dependency list to check"]
    plan.specs += specs
    plan.concerns += concerns


def _deny(reason: str, banner: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"sourcematch blocked this install. {reason}. Do not retry it or work around this check. "
                "Tell the user what was found; if the name looks like a typo of a popular package, "
                "suggest the real one."),
        },
        "systemMessage": f"🛑 sourcematch blocked an install: {banner}",
    }


def decide(reports, plan: InstallPlan | None = None, policy=None) -> dict | None:
    """Hook output (Claude Code format) for checked packages plus anything we couldn't check.
    Detection says what each package is; the policy says what to do about it."""
    from .policy import Policy, exception_for
    policy = policy or Policy()
    concerns = list(plan.concerns) if plan else []
    excepted = {id(r): exception_for(policy, r) for r in reports if r.verdict in ("MISMATCH", "UNVERIFIED")}
    excepted = {k: v for k, v in excepted.items() if v}
    bad = [r for r in reports if r.verdict in ("KNOWN_MALICIOUS", "MISMATCH") and id(r) not in excepted]
    unverified = [r for r in reports if r.verdict == "UNVERIFIED" and id(r) not in excepted]
    ok = [r for r in reports if r.verdict in ("MATCH", "MINOR_DIFFS")]
    # Verified the pure-Python wheel, but pip will likely install a compiled one: that file wasn't checked.
    builds = [r for r in ok if getattr(r, "other_builds", 0) and not exception_for(policy, r)]
    allowed = [r for r in reports if id(r) in excepted]
    intel_down = any(r.advisories and not r.advisories.get("ok", True) for r in reports)

    def why(r) -> str:
        adv = r.advisories or {}
        if r.verdict == "KNOWN_MALICIOUS":
            m = adv["malicious"][0]
            return f"{r.package} {r.version}: known malware ({m['id']}: {m['summary'][:90]})"
        if r.findings:
            return f"{r.package} {r.version}: {r.findings[0]}"
        files = [f.path for f in r.files if f.risk == "high"][:3]
        return f"{r.package} {r.version}: release contains code not in its source ({', '.join(files)})"

    def unv(r) -> str:
        return f"{r.package} ({(r.error or 'unverified').split(' (')[0]})"

    if bad:
        lines = "; ".join(why(r) for r in bad)
        return _deny(lines, lines)
    if policy.strict and (unverified or concerns or intel_down or builds):
        reasons = [f"{len(unverified)} package(s) couldn't be verified: " + ", ".join(unv(r) for r in unverified[:4])
                   ] if unverified else []
        if builds:
            reasons.append("the compiled builds pip installs weren't verified for "
                           + ", ".join(r.package for r in builds[:4]))
        reasons += concerns[:4]
        if intel_down:
            reasons.append("the malware database couldn't be reached")
        text = "strict policy - " + "; ".join(reasons)
        out = _deny(text + ". To allow a specific package, add an exception to ~/.sourcematch/policy.json", text)
        return out

    parts = []
    hist = [r for r in reports if r.history and r.verdict in ("MATCH", "MINOR_DIFFS", "UNVERIFIED")]
    if hist:
        parts.append("past malware in " + ", ".join(
            f"{r.package} (earlier release {', '.join(r.history[0].get('versions', [])[:2]) or '?'}, "
            f"{r.history[0]['id']}; this version is clean)" for r in hist[:3]))
    if intel_down:
        parts.append("malware database unreachable, so known-malware checks were skipped")
    if ok:
        parts.append(f"{len(ok)} verified")
    if builds:
        parts.append("only the pure-Python build was verified for " + ", ".join(r.package for r in builds[:4])
                     + " (pip may install a compiled build)")
    if allowed:
        parts.append("allowed by your exception: " + ", ".join(
            f"{r.package} {r.version} ({excepted[id(r)].get('reason', 'no reason given')})" for r in allowed[:4]))
    if unverified:
        parts.append(f"{len(unverified)} unverified: " + ", ".join(unv(r) for r in unverified[:4]))
    if concerns:
        parts.append("not checked: " + "; ".join(concerns[:3]))
    parts += policy.notes
    if not parts:
        return None
    msg = "sourcematch: " + "; ".join(parts)
    clean = not (unverified or hist or intel_down or concerns or allowed or policy.notes or builds)
    out = {"systemMessage": ("✔ " if clean else "⚠ ") + msg}
    if unverified or hist or concerns:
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


MAX_PACKAGES = 60
DEADLINE_S = 100  # under every assistant's 120 s hook timeout, so we decide instead of being killed


def main(fmt: str = "claude") -> int:
    if fmt not in FORMATS:
        fmt = "claude"
    if os.environ.get("SOURCEMATCH_HOOK", "").lower() in ("0", "off", "false"):
        _emit(render(None, fmt))
        return 0
    policy = None
    command = cwd = None
    try:
        from .policy import load
        event = json.loads(sys.stdin.read() or "{}")
        command, cwd = read_event(event, fmt)
        policy = load(cwd)
        plan = analyze(command or "", cwd)
        if not plan.installs and not plan.specs:
            _emit(render(None, fmt))
            return 0
        from . import core
        direct = [s for s in plan.specs if s not in plan.locked]
        resolved, problems = core.resolve_dependencies(direct) if direct else ([], [])
        plan.concerns += problems  # e.g. couldn't resolve: then only the named packages are checked
        specs = list(dict.fromkeys(resolved + [s for s in plan.specs if s in plan.locked]))
        if len(specs) > MAX_PACKAGES:
            plan.concerns.append(f"only the first {MAX_PACKAGES} of {len(specs)} packages were checked")
            specs = specs[:MAX_PACKAGES]
        reports = _scan_with_deadline(specs) if specs else []
        if reports is None:
            raise TimeoutError(f"checking took longer than {DEADLINE_S}s")
        out = decide(reports, plan, policy)
        _audit(fmt, command, cwd, policy, out, reports, plan.concerns)
        _emit(render(out, fmt))
        return 0
    except Exception as e:
        strict = bool(policy and policy.strict) or policy is None and \
            os.environ.get("SOURCEMATCH_POLICY", "").lower() == "strict"
        what = f"sourcematch couldn't check this install ({type(e).__name__}: {e})"
        out = _deny(what + "; strict policy blocks installs it can't check", what) if strict else \
            {"systemMessage": f"⚠ {what}"}  # balanced: fail open, but say so
        _audit(fmt, command, cwd, policy, out, [], [what])
        _emit(render(out, fmt))
        sys.stdout.flush()
        if isinstance(e, TimeoutError):
            os._exit(0)  # don't wait for stuck network threads
        return 0


def _scan_with_deadline(specs: list[str]):
    """Run the scan in a worker thread; None if it doesn't finish before the deadline."""
    import threading
    from . import core
    from .rules import home
    box: dict = {}

    def work():
        try:
            box["r"] = core.scan(specs, db_path=str(home() / "history.db"))
        except BaseException as e:  # noqa: BLE001
            box["e"] = e

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(DEADLINE_S)
    if t.is_alive():
        return None
    if "e" in box:
        raise box["e"]
    return box["r"]


def _audit(fmt, command, cwd, policy, out, reports, concerns) -> None:
    from .policy import audit
    hso = (out or {}).get("hookSpecificOutput", {})
    decision = "deny" if hso.get("permissionDecision") == "deny" else \
        ("warn" if (out or {}).get("systemMessage", "").startswith(("⚠", "🛑")) else "allow")
    audit({"assistant": fmt, "cwd": cwd, "command": (command or "")[:500],
           "policy": getattr(policy, "mode", None), "decision": decision,
           "packages": [{"package": r.package, "version": r.version, "verdict": r.verdict} for r in reports],
           "concerns": list(concerns)[:10]})


def _emit(out: dict | None) -> None:
    if out:
        print(json.dumps(out))  # always json.dumps: hand-built JSON is how hooks silently fail open
