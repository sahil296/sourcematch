"""`sourcematch deep PKG`: watch what a package DOES when it is installed and imported.

Static analysis can't see a payload that is decrypted or downloaded at runtime. This runs the
package for real, but only inside a throwaway container, and reports its behaviour:

  1. host: download the wheel from PyPI and check its sha256 (no package code runs here)
  2. container, network on:  pip installs the wheel's dependencies from wheels only
     (--only-binary :all: - wheels are unpacked, never executed, so no package code runs)
  3. container, NO network, read-only root, no capabilities, small memory/pid limits, no host
     folders except the installed files (read-only): import the package under an audit-hook
     monitor (sandbox_monitor.py) with bait secrets planted in a fake $HOME.

It refuses to run without Docker or Podman. Package code never runs on the host.
"""
from __future__ import annotations

import hashlib
import json
import re
import os
import secrets
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from . import core

IMAGE = os.environ.get("SOURCEMATCH_SANDBOX_IMAGE", "python:3.12-slim")
MONITOR = Path(__file__).with_name("sandbox_monitor.py")
NO_RUNTIME = ("The deep check runs the package's code, so it only runs inside a container - and no "
              "container runtime is running. Start Docker Desktop (or install Docker, Podman or "
              "Colima, all free), then try again. Nothing was run on your machine.")


def runtime() -> str | None:
    for name in ("docker", "podman"):
        exe = shutil.which(name)
        if not exe:
            continue
        try:
            if subprocess.run([exe, "info"], capture_output=True, timeout=20,
                              stdin=subprocess.DEVNULL).returncode == 0:
                return exe
        except (OSError, subprocess.TimeoutExpired):
            pass
    return None


def top_levels(wheel: Path) -> list[str]:
    """Importable top-level names in a wheel."""
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        for n in names:
            if n.endswith(".dist-info/top_level.txt"):
                tops = [t.strip() for t in z.read(n).decode().splitlines() if t.strip()]
                if tops:
                    return sorted(set(t.replace("/", ".") for t in tops))
    tops = set()
    for n in names:
        first = n.split("/", 1)[0]
        if first.endswith((".dist-info", ".data")):
            continue
        if "/" in n and n.endswith(".py"):
            tops.add(first)
        elif "/" not in n and n.endswith(".py"):
            tops.add(n[:-3])
    return sorted(tops)


def console_scripts(wheel: Path) -> list[str]:
    """console_scripts entry points declared in the wheel, as name=module:attr (at most 5)."""
    import configparser
    with zipfile.ZipFile(wheel) as z:
        for n in z.namelist():
            if n.count("/") == 1 and n.endswith(".dist-info/entry_points.txt"):
                cp = configparser.ConfigParser(delimiters=("=",), interpolation=None)
                cp.optionxform = str
                try:
                    cp.read_string(z.read(n).decode("utf-8", "replace"))
                except configparser.Error:
                    return []
                if cp.has_section("console_scripts"):
                    return [f"{k}={v}" for k, v in cp.items("console_scripts")
                            if re.fullmatch(r"[\w.-]+", k) and re.fullmatch(r"[\w.]+(:[\w.]+)?(\s*\[.*\])?", v.strip())][:5]
    return []


def _hardening(uid: bool = True) -> list[str]:
    flags = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256"]
    if uid and hasattr(os, "getuid"):
        flags += ["--user", f"{os.getuid()}:{os.getgid()}"]
    return flags


def install_cmd(rt: str, name: str, wheel_dir: Path, site: Path, wheel: str, deps: bool = True) -> list[str]:
    return [rt, "run", "--rm", "--name", name, *_hardening(), "--memory", "1g",
            "-e", "HOME=/tmp", "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1", "--tmpfs", "/tmp",
            "-v", f"{wheel_dir}:/in:ro", "-v", f"{site}:/site",
            IMAGE, "python", "-m", "pip", "install", "--quiet", "--no-compile", "--only-binary", ":all:",
            *([] if deps else ["--no-deps"]), "--target", "/site", f"/in/{wheel}"]


def run_cmd(rt: str, name: str, site: Path, tops: list[str], monitor: Path = MONITOR,
            clis: list[str] = ()) -> list[str]:
    return [rt, "run", "--rm", "-i", "--name", name, *_hardening(),
            "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,size=64m",
            "--memory", "512m", "--cpus", "1",
            "-e", "HOME=/tmp/home", "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-v", f"{site}:/site:ro", "-v", f"{monitor}:/monitor.py:ro",
            IMAGE, "python", "-I", "-S", "/monitor.py", "/site", *tops, *[f"--cli={c}" for c in clis]]


def _docker(cmd: list[str], rt: str, name: str, timeout: int, stdin: str | None = None):
    try:
        return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout,
                              stdin=None if stdin is not None else subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        subprocess.run([rt, "kill", name], capture_output=True, timeout=30)  # the client dying doesn't stop it
        return None


SEVERITY = {"high": 0, "medium": 1, "low": 2}


def judge(events: list[dict]) -> tuple[str, list[str]]:
    """High-severity behaviour makes the verdict; medium is shown; low (ordinary code generation) is dropped."""
    # Correlate: a command reaching the network (update checks, API clients) is normal on its own;
    # combined with touching secrets anywhere in the run it is the exfiltration pattern.
    touched_secrets = any(e["kind"] == "secrets" for e in events)
    events = [dict(e, severity="medium") if e["kind"] == "network" and str(e.get("phase", "")).startswith("cli ")
              and not touched_secrets else e for e in events]
    high = [e for e in events if e["severity"] == "high"]
    seen, lines = set(), []
    for e in sorted(events, key=lambda e: SEVERITY.get(e["severity"], 3)):
        if e["severity"] == "low":
            continue
        key = (e["kind"], e["origin"]) if e["kind"] == "dynamic-code" else (e["kind"], e["detail"])
        if key in seen:
            continue
        seen.add(key)
        where = f" ({e['origin']})" if e.get("origin") else ""
        lines.append(f"[{e['severity']}] {e['kind']}: {e['detail']}{where} - during {e['phase']}")
    return ("SUSPICIOUS_BEHAVIOR" if high else "NO_SUSPICIOUS_BEHAVIOR"), lines[:40]


def finalize(report: dict, tops: list[str]) -> tuple[str, list[str]]:
    """Verdict for a monitor report. A failed import is never a clean result: the code after the
    failing line never ran, so silence proves nothing."""
    verdict, evidence = judge(report["events"])
    failed = report.get("failed_imports", [])
    if verdict == "NO_SUSPICIOUS_BEHAVIOR" and (failed or not tops):
        verdict = "ANALYSIS_INCOMPLETE"
        evidence = [f"[incomplete] couldn't import {', '.join(failed) or 'anything (no modules found)'}; "
                    "code after the failure never ran"] + evidence
    return verdict, evidence


def deep(spec: str, timeout: int = 120) -> dict:
    rt = runtime()
    if not rt:
        return {"ok": False, "package": spec, "error": NO_RUNTIME}
    name, _, version = spec.partition("==")
    try:
        meta = core.pypi_meta(name, version or None)
    except Exception as e:
        return {"ok": False, "package": spec, "error": f"PyPI lookup failed: {e}"}
    version = version or meta["info"]["version"]
    wheel = core.pick_wheel(meta.get("urls") or meta.get("releases", {}).get(version, []))
    if not wheel:
        return {"ok": False, "package": f"{name}=={version}",
                "error": "no pure-Python wheel - compiled packages aren't supported by the deep check yet"}
    data = core.http_get(wheel["url"], timeout=120)
    if hashlib.sha256(data).hexdigest() != wheel.get("digests", {}).get("sha256"):
        return {"ok": False, "package": f"{name}=={version}", "error": "wheel does not match PyPI's sha256"}
    return _run(rt, data, wheel["filename"], f"{name}=={version}", timeout)


def deep_wheel(path: str | Path, timeout: int = 120) -> dict:
    """Deep-check a wheel file you already have (vendored, from a mirror, or a suspicious download)."""
    rt = runtime()
    if not rt:
        return {"ok": False, "package": str(path), "error": NO_RUNTIME}
    p = Path(path)
    if not (p.is_file() and p.name.endswith(".whl")):
        return {"ok": False, "package": str(path), "error": "not a .whl file"}
    return _run(rt, p.read_bytes(), p.name, p.name, timeout)


def _run(rt: str, data: bytes, filename: str, label: str, timeout: int) -> dict:
    wheel = {"filename": filename}
    tag = secrets.token_hex(6)
    # Under ~/.sourcematch, not /tmp: Docker Desktop, Colima and Podman on macOS all share the home
    # folder with containers by default, but not always /var/folders.
    from .rules import home
    (home() / "sandbox").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="deep-", dir=home() / "sandbox") as tmp:
        wheel_dir, site = Path(tmp) / "in", Path(tmp) / "site"
        monitor = Path(tmp) / "monitor.py"
        shutil.copyfile(MONITOR, monitor)
        wheel_dir.mkdir()
        site.mkdir()
        os.chmod(site, 0o777)  # the container user must be able to write here
        (wheel_dir / wheel["filename"]).write_bytes(data)
        tops = top_levels(wheel_dir / wheel["filename"])
        clis = console_scripts(wheel_dir / wheel["filename"])

        deps_ok = True
        r = _docker(install_cmd(rt, f"sm-install-{tag}", wheel_dir, site, wheel["filename"]), rt,
                    f"sm-install-{tag}", 600)
        if r is None or r.returncode != 0:  # some dependency has no wheel: install just the package
            deps_ok = False
            r = _docker(install_cmd(rt, f"sm-install2-{tag}", wheel_dir, site, wheel["filename"], deps=False),
                        rt, f"sm-install2-{tag}", 300)
            if r is None or r.returncode != 0:
                err = (r.stderr if r else "timed out")[-400:]
                return {"ok": False, "package": label, "error": f"sandbox install failed: {err}"}

        nonce = secrets.token_hex(16)
        r = _docker(run_cmd(rt, f"sm-run-{tag}", site, tops, monitor, clis), rt, f"sm-run-{tag}", timeout, stdin=nonce + "\n")
        if r is None:
            return {"ok": True, "package": label, "verdict": "ANALYSIS_INCOMPLETE",
                    "evidence": [f"[incomplete] import did not finish within {timeout}s (hung, stalling, or "
                                 "waiting for something) - not a clean result"], "imported": tops}
        line = next((ln for ln in r.stdout.splitlines() if ln.startswith(nonce + " ")), None)
        if not line:
            return {"ok": True, "package": label, "verdict": "SUSPICIOUS_BEHAVIOR",
                    "evidence": ["[high] the monitor's report never arrived - the package killed or "
                                 "interfered with the process"], "stderr": r.stderr[-400:], "imported": tops}
        report = json.loads(line[len(nonce) + 1:])

    verdict, evidence = finalize(report, tops)
    return {"ok": True, "package": label, "verdict": verdict, "evidence": evidence,
            "imported": tops, "import_errors": report["errors"], "stubbed_modules": report["stubbed"],
            "dependencies_installed": deps_ok, "seconds": report["seconds"],
            "commands_run": [c.split("=")[0] + " --help" for c in report.get("clis", [])],
            "command_errors": report.get("cli_errors", []),
            "limits": ("Watched install (.pth), import and each command's --help, with no network. Code "
                       "that waits, detects a sandbox, or only runs for specific arguments or function "
                       "calls may stay hidden.")}
