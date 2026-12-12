"""
clients.py - `sourcematch setup`: register the MCP server with every AI assistant on this machine.

Each assistant is configured the way it prefers:
  * its own CLI when it has one (claude / codex / gemini `mcp add`) - it knows its format best
  * otherwise a careful merge of its JSON config: backup first, never overwrite a file we
    can't parse, only our own "sourcematch" entry is touched, re-running is a no-op.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import __version__

NAME = "sourcematch"
REPO = "https://github.com/sahil296/sourcematch"


def server_command() -> list[str]:
    """How every assistant should start the server. Absolute paths, because GUI apps
    (Cursor, Claude Desktop, VS Code) don't get your shell's PATH."""
    uvx = shutil.which("uvx")
    if uvx:
        return [uvx, "--from", f"git+{REPO}@v{__version__}", "sourcematch-mcp"]
    exe = Path(sys.executable).parent / ("sourcematch-mcp.exe" if os.name == "nt" else "sourcematch-mcp")
    if exe.exists() and "cache" not in exe.parts and "uv" not in exe.parts:
        return [str(exe)]
    raise RuntimeError("uv is needed: install it with `curl -LsSf https://astral.sh/uv/install.sh | sh`, then run setup again")


def _home() -> Path:
    return Path.home()


def _app_support(*parts: str) -> Path:
    """Per-OS application config folder."""
    if sys.platform == "darwin":
        return _home().joinpath("Library", "Application Support", *parts)
    if os.name == "nt":
        return Path(os.environ.get("APPDATA", _home() / "AppData" / "Roaming")).joinpath(*parts)
    return Path(os.environ.get("XDG_CONFIG_HOME", _home() / ".config")).joinpath(*parts)


# ---------------------------------------------------------------- JSON config files

def _merge_json(path: Path, key: str, entry: dict | None, dry: bool) -> str:
    """Set (or with entry=None, delete) path[key]["sourcematch"]. Returns a status word."""
    if path.exists():
        try:
            data = json.loads(path.read_text() or "{}")
        except ValueError:
            return f"skipped: {path} isn't plain JSON (has comments?), left untouched"
        if not isinstance(data, dict):
            return f"skipped: unexpected format in {path}"
    else:
        if entry is None:
            return "not configured"
        data = {}
    servers = data.setdefault(key, {})
    if entry is None:
        if NAME not in servers:
            return "not configured"
        if not dry:
            servers.pop(NAME)
    else:
        if servers.get(NAME) == entry:
            return "already set up"
        if not dry:
            servers[NAME] = entry
    if dry:
        return "would remove" if entry is None else "would add"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = path.with_name(path.name + ".sourcematch-backup")
        if not backup.exists():
            shutil.copy2(path, backup)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)
    return "removed" if entry is None else "added"


def _with_path(status: str, path: Path) -> str:
    return status if str(path) in status else f"{status} ({path})"


def _std_entry(cmd: list[str]) -> dict:
    return {"command": cmd[0], "args": cmd[1:]}


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)


# ---------------------------------------------------------------- install-guard hooks

GUARD_MARK = "sourcematch-guard"
PREFILTER = r"(^|[^[:alnum:]_])(pip[0-9.]*|uv|uvx|poetry|pipx|pdm|pipenv|pip-sync)([^[:alnum:]_]|$)"


GUARD_FAILSAFE = r"""strict() {
  [ "${SOURCEMATCH_POLICY:-}" = strict ] && return 0
  [ -n "${SOURCEMATCH_POLICY:-}" ] && [ "${SOURCEMATCH_POLICY}" != balanced ] && return 0  # unknown value: be safe
  for f in "${SOURCEMATCH_HOME:-$HOME/.sourcematch}/policy.json" ./.sourcematch.json; do
    [ -f "$f" ] && grep -Eq '"mode"[[:space:]]*:[[:space:]]*"strict"' "$f" && return 0
  done
  return 1
}
# When the check itself can't run: strict blocks, balanced warns.
cant_check() {
  why="sourcematch couldn't check this install: $1"
  if strict; then
    case "$fmt" in
      gemini) printf '{"decision": "deny", "reason": "%s (strict policy)"}\n' "$why" ;;
      cursor) printf '{"permission": "deny", "user_message": "%s (strict policy)", "agent_message": "%s (strict policy)"}\n' "$why" "$why" ;;
      *) printf '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "%s (strict policy)"}, "systemMessage": "%s (strict policy)"}\n' "$why" "$why" ;;
    esac
  else
    case "$fmt" in
      gemini) printf '{"decision": "allow", "systemMessage": "%s"}\n' "$why" ;;
      cursor) printf '{"permission": "allow", "user_message": "%s"}\n' "$why" ;;
      *) printf '{"systemMessage": "%s"}\n' "$why" ;;
    esac
  fi
  exit 0
}"""


def guard_script(cmd: list[str]) -> str:
    """Shell guard that every assistant's hook calls. Exits in milliseconds for ordinary
    commands; only Python installs start sourcematch. Absolute paths: GUI apps lack your PATH.
    If uv is missing or sourcematch crashes, it follows the policy: strict blocks, balanced warns."""
    run = " ".join(f'"{c}"' for c in cmd[:-1]) + " sourcematch hook"  # uvx --from git+...@vX
    return f"""#!/bin/sh
# {GUARD_MARK}: written by `sourcematch setup` - checks Python installs before AI agents run them.
fmt="${{1:-claude}}"
input=$(cat)
quiet() {{ [ "$fmt" = cursor ] && echo '{{"permission": "allow"}}'; exit 0; }}
{GUARD_FAILSAFE}
printf '%s' "$input" | grep -qE '{PREFILTER}' || quiet
[ -x "{cmd[0]}" ] || cant_check "uv is not installed (https://docs.astral.sh/uv/)"
out=$(printf '%s' "$input" | {run} --format "$fmt")
rc=$?
[ -n "$out" ] && {{ printf '%s\n' "$out"; exit 0; }}
[ "$rc" -ne 0 ] && cant_check "it failed to start (exit $rc)"
quiet
"""


def _guard_path() -> Path:
    from .rules import home
    return home() / "hooks" / "check-install.sh"


def _write_guard(cmd: list[str], dry: bool) -> Path:
    path = _guard_path()
    if not dry:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(guard_script(cmd))
        path.chmod(0o755)
    return path


def _is_ours(group) -> bool:
    """Our hook entries call the guard script at ~/.sourcematch/hooks/check-install.sh."""
    text = json.dumps(group)
    return "sourcematch" in text and "check-install.sh" in text


def _merge_hook(path: Path, event: str, entry: dict, dry: bool, extra_top: dict | None = None) -> str:
    """Add (or with entry=None remove) our hook in a hooks file shaped {"hooks": {event: [...]}}.
    Other hooks are kept; ours are recognised by the guard script's path (see _is_ours)."""
    if path.exists():
        try:
            data = json.loads(path.read_text() or "{}")
        except ValueError:
            return f"skipped: {path} isn't plain JSON, left untouched"
    else:
        if entry is None:
            return "no hook"
        data = {}
    hooks = data.setdefault("hooks", {})
    groups = [g for g in hooks.get(event, []) if not _is_ours(g)]
    had = len(groups) != len(hooks.get(event, []))
    if entry is None:
        if not had:
            return "no hook"
    elif [*groups, entry] == hooks.get(event):
        return "hook already set up"
    if dry:
        return "would remove hook" if entry is None else "would add hook"
    hooks[event] = groups + ([entry] if entry is not None else [])
    if not hooks[event]:
        hooks.pop(event)
    for k, v in (extra_top or {}).items():
        data.setdefault(k, v)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = path.with_name(path.name + ".sourcematch-backup")
        if not backup.exists():
            shutil.copy2(path, backup)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)
    return "hook removed" if entry is None else "hook added"


def guard_entries(fmt: str) -> tuple[Path, str, dict, dict | None]:
    """(hooks file, event, our entry, extra top-level keys) for each assistant."""
    cmd = f'sh "{_guard_path()}" {fmt}'
    if fmt == "claude":
        return (_home() / ".claude" / "settings.json", "PreToolUse",
                {"matcher": "Bash", "hooks": [{"type": "command", "command": cmd, "timeout": 120}]}, None)
    if fmt == "codex":
        return (_home() / ".codex" / "hooks.json", "PreToolUse",
                {"matcher": "^Bash$", "hooks": [{"type": "command", "command": cmd, "timeout": 120,
                                                 "statusMessage": "sourcematch: checking packages"}]}, None)
    if fmt == "gemini":
        return (_home() / ".gemini" / "settings.json", "BeforeTool",
                {"matcher": "run_shell_command", "hooks": [{"name": "sourcematch", "type": "command",
                                                            "command": cmd, "timeout": 120000,
                                                            "description": "Blocks malicious Python package installs"}]},
                None)
    return (_home() / ".cursor" / "hooks.json", "beforeShellExecution",
            {"command": cmd, "timeout": 120, "matcher": "pip|uv|poetry|pipx"}, {"version": 1})


def install_guard(fmt: str, cmd: list[str] | None, dry: bool) -> str:
    path, event, entry, extra = guard_entries(fmt)
    if cmd is None:
        return _merge_hook(path, event, None, dry)
    _write_guard(cmd, dry)
    return _merge_hook(path, event, entry, dry, extra)


# ---------------------------------------------------------------- assistants

@dataclass
class Client:
    name: str
    detect: Callable[[], bool]
    install: Callable[[list[str], bool], str]
    remove: Callable[[bool], str]
    note: str = ""
    guard: str | None = None  # hook format, if this assistant can block installs


def _json_client(name: str, path: Callable[[], Path], key: str = "mcpServers",
                 entry: Callable[[list[str]], dict] = _std_entry, folder: Callable[[], Path] | None = None,
                 note: str = "") -> Client:
    return Client(
        name=name,
        detect=lambda: (folder or (lambda: path().parent))().exists(),
        install=lambda cmd, dry: _with_path(_merge_json(path(), key, entry(cmd), dry), path()),
        remove=lambda dry: _with_path(_merge_json(path(), key, None, dry), path()),
        note=note,
    )


def _cli_client(name: str, exe: str, add: Callable[[str, list[str]], list[str]],
                rm: Callable[[str], list[str]], listing: Callable[[str], list[str]], note: str = "") -> Client:
    def present(binary: str) -> bool:
        out = _run(listing(binary))
        return out.returncode == 0 and NAME in out.stdout + out.stderr

    def install(cmd: list[str], dry: bool) -> str:
        binary = shutil.which(exe)
        if dry:
            return "would add (via `%s mcp add`)" % exe
        if present(binary):
            _run(rm(binary))  # replace, so a re-run refreshes the pinned version
        r = _run(add(binary, cmd))
        return "added" if r.returncode == 0 else f"failed: {(r.stderr or r.stdout).strip()[:160]}"

    def remove(dry: bool) -> str:
        binary = shutil.which(exe)
        if not present(binary):
            return "not configured"
        if dry:
            return "would remove"
        r = _run(rm(binary))
        return "removed" if r.returncode == 0 else f"failed: {(r.stderr or r.stdout).strip()[:160]}"

    return Client(name=name, detect=lambda: shutil.which(exe) is not None, install=install, remove=remove, note=note)


def _with_guard(c: Client, fmt: str) -> Client:
    c.guard = fmt
    return c


def _claude_plugin_installed() -> bool:
    try:
        s = json.loads((_home() / ".claude" / "settings.json").read_text())
        return any(k.startswith(f"{NAME}@") for k in (s.get("enabledPlugins") or {}))
    except (OSError, ValueError):
        return False


def clients() -> list[Client]:
    claude_cli = _cli_client(
        "Claude Code", "claude",
        add=lambda b, cmd: [b, "mcp", "add", "--scope", "user", NAME, "--", *cmd],
        rm=lambda b: [b, "mcp", "remove", "--scope", "user", NAME],
        listing=lambda b: [b, "mcp", "get", NAME])
    plugin_aware = Client(
        name="Claude Code",
        detect=claude_cli.detect,
        install=lambda cmd, dry: ("already installed as a plugin (blocking hook included)"
                                  if _claude_plugin_installed() else claude_cli.install(cmd, dry)),
        remove=claude_cli.remove,
        guard="claude")
    return [
        plugin_aware,
        _with_guard(_cli_client("Codex (CLI, IDE extension, ChatGPT app)", "codex",
                                add=lambda b, cmd: [b, "mcp", "add", NAME, "--", *cmd],
                                rm=lambda b: [b, "mcp", "remove", NAME],
                                listing=lambda b: [b, "mcp", "list"]), "codex"),
        _with_guard(_cli_client("Gemini CLI", "gemini",
                                add=lambda b, cmd: [b, "mcp", "add", "--scope", "user", NAME, cmd[0], "--", *cmd[1:]],
                                rm=lambda b: [b, "mcp", "remove", "--scope", "user", NAME],
                                listing=lambda b: [b, "mcp", "list"]), "gemini"),
        _with_guard(_json_client("Cursor", lambda: _home() / ".cursor" / "mcp.json"), "cursor"),
        _json_client("Windsurf", lambda: _home() / ".codeium" / "windsurf" / "mcp_config.json"),
        _json_client("VS Code (Copilot)", lambda: _app_support("Code", "User", "mcp.json"), key="servers",
                     entry=lambda cmd: {"type": "stdio", **_std_entry(cmd)}),
        _json_client("Claude Desktop", lambda: _app_support("Claude", "claude_desktop_config.json")),
    ]


def run(remove: bool = False, dry_run: bool = False, only: list[str] | None = None) -> int:
    try:
        cmd = None if remove else server_command()
    except RuntimeError as e:
        print(f"✘ {e}")
        return 1
    found = 0
    notes: list[str] = []
    for cl in clients():
        if only and not any(o.lower() in cl.name.lower() for o in only):
            continue
        if not cl.detect():
            print(f"  –  {cl.name:<42} not installed")
            continue
        found += 1
        try:
            status = cl.remove(dry_run) if remove else cl.install(cmd, dry_run)
            if cl.guard and not status.startswith("failed"):
                if cl.guard == "claude" and _claude_plugin_installed() and not remove:
                    pass  # the plugin ships its own hook
                else:
                    g = install_guard(cl.guard, None if remove else cmd, dry_run)
                    if g not in ("no hook",):
                        status += f"; {g}"
                    if cl.guard == "codex" and g == "hook added":
                        notes.append("Codex: run /hooks once and trust the sourcematch hook (Codex asks "
                                     "you to approve hooks, and again after each update).")
        except Exception as e:  # one broken assistant must not stop the others
            status = f"failed: {e}"
        mark = "✘" if status.startswith("failed") or status.startswith("skipped") else "✔"
        print(f"  {mark}  {cl.name:<42} {status}")
    if not found:
        print("No supported AI assistant found. Supported: Claude Code, Codex, Gemini CLI, Cursor, "
              "Windsurf, VS Code, Claude Desktop.")
        return 1
    for n in notes:
        print(f"\n  note: {n}")
    if not remove and not dry_run:
        print("\nRestart any assistant that was open. Installs are now checked automatically in "
              "Claude Code, Codex, Gemini CLI and Cursor;\nin the others, ask: \"is requests safe to install?\"")
    return 0
