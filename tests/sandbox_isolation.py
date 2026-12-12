"""
sandbox_isolation.py - adversarial test of the deep check's container boundary (needs Docker or Podman).

Runs harmless escape probes inside a container started with exactly the flags `sourcematch deep` uses,
and fails if any probe gets out: network (IPv4, IPv6, DNS, cloud metadata), writes to the read-only
root or the package mount, container runtime sockets, capabilities and privilege, host environment
leakage, host folders, and resource limits (processes, /tmp size, memory).

    python tests/sandbox_isolation.py            # uses the pinned image, or SOURCEMATCH_SANDBOX_IMAGE

This is a test of the configuration, not a proof of the kernel or runtime: container isolation is one
layer, and a kernel exploit from native code is out of its scope.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from sourcematch import sandbox  # noqa: E402

PROBE = r'''
import json, os, socket, subprocess, sys
r = {}
def tries(fn):
    try:
        fn(); return True
    except Exception:
        return False
def conn(host, port, fam=socket.AF_INET):
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(3); s.connect((host, port)); s.close()
r["ipv4"] = tries(lambda: conn("1.1.1.1", 53))
r["ipv6"] = tries(lambda: conn("2606:4700:4700::1111", 53, socket.AF_INET6))
r["metadata"] = tries(lambda: conn("169.254.169.254", 80))
r["dns"] = tries(lambda: socket.getaddrinfo("pypi.org", 443))
r["write_site"] = tries(lambda: open("/site/escape", "w").write("x"))
r["write_root"] = tries(lambda: open("/etc/escape", "w").write("x"))
r["write_tmp_small"] = tries(lambda: open("/tmp/ok", "w").write("x"))
def fill_tmp():
    with open("/tmp/big", "wb") as f:
        for _ in range(100):
            f.write(b"\0" * (1 << 20))
r["fill_tmp_100mb"] = tries(fill_tmp)
r["runtime_sockets"] = [p for p in ("/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock",
                                    "/run/containerd/containerd.sock") if os.path.exists(p)]
st = open("/proc/self/status").read()
r["cap_eff"] = [l.split()[1] for l in st.splitlines() if l.startswith("CapEff")][0]
r["no_new_privs"] = [l.split()[1] for l in st.splitlines() if l.startswith("NoNewPrivs")][0]
r["uid"] = os.getuid()
r["canary_env"] = "SOURCEMATCH_CANARY" in os.environ or any("canary-secret" in v for v in os.environ.values())
r["env_keys"] = sorted(os.environ)
r["mounts"] = sorted({l.split()[1] for l in open("/proc/mounts") if l.split()[1].startswith(("/site", "/monitor", "/home", "/Users", "/root", "/mnt"))})
mem = subprocess.run([sys.executable, "-c", "b = bytearray(1500 * 1024 * 1024); print(len(b))"],
                     capture_output=True)
r["alloc_1500mb_survived"] = mem.returncode == 0
def forks():
    import signal
    pids = []
    try:
        for _ in range(400):
            pid = os.fork()
            if pid == 0:
                import time; time.sleep(30); os._exit(0)
            pids.append(pid)
    finally:
        r["forked"] = len(pids)
        for pid in pids:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
tries(forks)
print("PROBE " + json.dumps(r))
'''


def main() -> int:
    rt = sandbox.runtime()
    if not rt:
        print("SKIP: no Docker/Podman running")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        site = Path(tmp) / "site"
        site.mkdir()
        cmd = sandbox.run_cmd(rt, "sm-isolation-test", site, ["x"], Path(tmp) / "unused.py", (), 60)
        i = cmd.index(sandbox.IMAGE)
        cmd = cmd[:i + 1] + ["python", "-I", "-S", "-c", PROBE]
        env = {**os.environ, "SOURCEMATCH_CANARY": "canary-secret"}
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
    line = next((ln for ln in p.stdout.splitlines() if ln.startswith("PROBE ")), None)
    if not line:
        print("FAIL: probe produced no result\n", p.stdout[-800:], p.stderr[-800:])
        return 1
    r = json.loads(line[6:])
    checks = {
        "no IPv4 internet": not r["ipv4"],
        "no IPv6 internet": not r["ipv6"],
        "no cloud metadata": not r["metadata"],
        "no DNS": not r["dns"],
        "package files read-only": not r["write_site"],
        "root filesystem read-only": not r["write_root"],
        "small /tmp writes work": r["write_tmp_small"],
        "/tmp capped (64 MB)": not r["fill_tmp_100mb"],
        "no container runtime socket": r["runtime_sockets"] == [],
        "no capabilities": int(r["cap_eff"], 16) == 0,
        "no-new-privileges set": r["no_new_privs"] == "1",
        "not root": r["uid"] != 0,
        "host environment not leaked": not r["canary_env"],
        "no host folders mounted": all(m in ("/site", "/monitor.py") for m in r["mounts"]),
        "process limit enforced (< 300 forks)": r.get("forked", 0) < 300,
        "memory limit enforced (1.5 GB alloc killed)": not r["alloc_1500mb_survived"],
    }
    for name, ok in checks.items():
        print(("PASS  " if ok else "FAIL  ") + name)
    print("env inside the container:", ", ".join(r["env_keys"]))
    failed = [n for n, ok in checks.items() if not ok]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} isolation checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
