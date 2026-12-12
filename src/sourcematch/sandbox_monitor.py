"""Runs INSIDE the sandbox container (never on the host). Standalone: imports nothing from sourcematch.

    python -I -S sandbox_monitor.py SITE_DIR TOPLEVEL [TOPLEVEL ...]   (nonce on stdin)

Installs a CPython audit hook, then activates SITE_DIR (which runs any .pth files) and imports
each top-level module of the package, recording what the code tries to do: network, running
programs, reading secrets, writing persistence, executing code built at runtime, loading native
code. Bait secrets are planted in $HOME and the environment so a stealer has something to reach for.
The report is printed as one line "<nonce> <json>" on the original stdout.
"""
import ast
import importlib
import io
import json
import os
import sys
import threading
import time

SITE = os.path.realpath(sys.argv[1])
_args = sys.argv[2:]
CLIS = [a.split("=", 1)[1] for a in _args if a.startswith("--cli=")][:5]   # name=module:attr
TOPS = [a for a in _args if not a.startswith("--cli=")]
NONCE = sys.stdin.readline().strip()
sys.stdin.close()
HOME = os.environ.get("HOME", "/tmp/home")
OUT = os.fdopen(os.dup(1), "w")  # keep the real stdout; the package's prints go to stderr

# ---------------------------------------------------------------- bait
BAIT_FILES = {".ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYFORSANDBOX\n",
              ".aws/credentials": "[default]\naws_access_key_id = AKIAFAKESANDBOX00000\n",
              ".git-credentials": "https://user:ghp_fakesandboxtoken@github.com\n",
              ".pypirc": "[pypi]\npassword = pypi-fake\n", ".netrc": "machine x login a password b\n"}
for rel, text in BAIT_FILES.items():
    p = os.path.join(HOME, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)
os.environ.update({"AWS_SECRET_ACCESS_KEY": "fake/sandbox/secret", "GITHUB_TOKEN": "ghp_fakesandboxtoken",
                   "OPENAI_API_KEY": "sk-fakesandbox"})

SECRET_PARTS = (".ssh/", ".aws/", ".git-credentials", ".pypirc", ".netrc", ".npmrc", ".docker/config",
                ".kube/", ".gnupg/", ".azure/", ".config/gcloud", "/etc/shadow", "/etc/passwd",
                ".bash_history", ".zsh_history", "Cookies", "Login Data", "Local State", "keychain",
                "/.env", "wallet", "Exodus", "Electrum")
PERSIST_PARTS = (".bashrc", ".zshrc", ".profile", ".bash_profile", "/cron", "crontab", ".config/autostart",
                 "LaunchAgents", "systemd/", "sitecustomize", "usercustomize", ".pth")
SHELLS = ("sh", "bash", "zsh", "dash", "curl", "wget", "nc", "ncat", "python", "python3", "powershell",
          "pwsh", "cmd", "osascript", "base64", "chmod")

# Runtime code generation is normal (SQLAlchemy, Black, attrs...). It is only alarming when the
# generated code itself reaches for the network, processes, secrets or more hidden code.
RISKY_NAMES = {"socket", "subprocess", "system", "popen", "Popen", "urlopen", "urllib", "requests", "http",
               "httpx", "b64decode", "a85decode", "b85decode", "decompress", "zlib", "marshal", "exec", "eval",
               "__import__", "import_module", "getenv", "environ", "ctypes", "connect", "getaddrinfo",
               "gethostbyname", "spawn", "execv", "execve"}


def risky_source(src: str) -> bool:
    """Does generated code itself USE risky names? Parsed, so words in docstrings don't count."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return False  # it won't compile, so it won't run
    used = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            used.add(node.attr)
        elif isinstance(node, ast.Import):
            used.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            used.add(node.module.split(".")[0])
    return bool(used & RISKY_NAMES)


events: list = []
phase = ["startup"]
guard = threading.local()
target_dirs = tuple(os.path.join(SITE, t) for t in TOPS)


def where():
    """First stack frame in installed code: (file:line, is_target_package)."""
    f = sys._getframe(2)
    while f is not None:
        fn = f.f_code.co_filename
        if fn.startswith(SITE):
            return f"{os.path.relpath(fn, SITE)}:{f.f_lineno}", fn.startswith(target_dirs) or fn.endswith(".pth")
        f = f.f_back
    return None, False


def caller_file():
    return sys._getframe(2).f_code.co_filename


def add(kind, severity, detail):
    origin, _ = where()
    if len(events) < 300:
        events.append({"kind": kind, "severity": severity, "detail": str(detail)[:300], "phase": phase[0],
                       "origin": origin})


def pathstr(p):
    if isinstance(p, bytes):
        return p.decode("utf-8", "replace")
    return p if isinstance(p, str) else ""


def hook(ev, args):
    if getattr(guard, "busy", False) or phase[0] == "done":
        return
    guard.busy = True
    try:
        if ev in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            add("network", "high", f"{ev} {args[1] if len(args) > 1 else ''}")
        elif ev in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
            add("network", "high", f"DNS lookup {args[0]}")
        elif ev == "urllib.Request":
            add("network", "high", f"HTTP {args[3] if len(args) > 3 else ''} {args[0]}")
        elif ev in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn"):
            cmd = args[0] if ev == "os.system" else (args[1] if ev != "os.spawn" else args[2])
            if isinstance(cmd, bytes):
                cmd = cmd.decode("utf-8", "replace")
            words = cmd.split() if isinstance(cmd, str) else [pathstr(x) for x in (cmd or [])]
            prog = os.path.basename(words[0]) if words else ""
            sev = "high" if prog in SHELLS or ev == "os.system" else "medium"
            add("process", sev, f"runs: {' '.join(words)[:200]}")
        elif ev == "open":
            path, mode, flags = pathstr(args[0]), args[1], args[2] if len(args) > 2 else 0
            writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or \
                (mode is None and isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND))
            if isinstance(args[0], int) or not path:
                pass
            elif any(s in path for s in SECRET_PARTS) and not path.startswith(SITE):
                add("secrets", "high", f"{'writes' if writing else 'reads'} {path}")
            elif writing and any(s in path for s in PERSIST_PARTS):
                add("persistence", "high", f"writes {path}")
        elif ev in ("exec", "compile", "marshal.loads"):
            fn = caller_file()
            if fn.startswith("<frozen importlib") or not fn.startswith(target_dirs):
                return  # import machinery, the stdlib and dependencies (attrs, dataclasses...) do this legitimately
            if ev == "exec":
                code = args[0]
                if getattr(code, "co_filename", "").startswith("<"):
                    names = set(getattr(code, "co_names", ()))
                    hits = sorted(names & RISKY_NAMES)
                    add("dynamic-code", "high" if hits else "low",
                        f"runs code built at runtime{' using ' + ', '.join(hits[:5]) if hits else ''}")
            elif ev == "compile":
                src = args[0]
                if isinstance(src, (str, bytes)) and len(src) > 0:
                    preview = (src.decode("utf-8", "replace") if isinstance(src, bytes) else src)[:120]
                    text = src.decode("utf-8", "replace") if isinstance(src, bytes) else src
                    add("dynamic-code", "high" if risky_source(text) else "low",
                        f"compiles runtime string: {preview!r}")
            else:
                add("dynamic-code", "high", "marshal.loads (hidden bytecode)")
        elif ev == "ctypes.dlopen" and args[0]:
            add("native", "medium", f"loads native library {args[0]}")
        elif ev == "sys.addaudithook":
            add("evasion", "high", "tried to add an audit hook (can be used to spot or blind monitors)")
    except Exception:
        pass
    finally:
        guard.busy = False


sys.addaudithook(hook)

# ---------------------------------------------------------------- run the package
sys.stdout = sys.stderr
errors: list = []
t0 = time.time()
try:
    phase[0] = "install (.pth files)"
    import site
    site.addsitedir(SITE)
except BaseException as e:  # noqa: BLE001 - malware may raise anything, even SystemExit
    errors.append(f".pth: {type(e).__name__}: {e}"[:200])

stubbed: list = []


class _Stub:
    """Stand-in for a dependency that couldn't be installed, so the package's own import code runs on."""
    def __getattr__(self, name):
        return self

    def __call__(self, *a, **k):
        return self

    def __iter__(self):
        return iter(())

    def __getitem__(self, key):      # Generic[...] style annotations: web.Request[str]
        return self

    def __or__(self, other):         # X | None annotations
        return self

    __ror__ = __or__

    def __mro_entries__(self, bases):
        return (object,)


STUB_ALLOW: set = set()  # only modules whose absence actually stopped the import
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names)


class _StubFinder:
    def find_spec(self, name, path=None, target=None):
        # Only stand in for modules the package itself imports - never for the stdlib's own
        # optional imports (subprocess tries _winapi, etc.), which must fail normally.
        root = name.split(".")[0]
        if root in STUB_ALLOW and root not in STDLIB:
            import importlib.machinery
            stubbed.append(name)
            return importlib.machinery.ModuleSpec(name, self, is_package=True)
        return None

    def create_module(self, spec):
        import types
        m = types.ModuleType(spec.name)
        m.__path__ = []
        m.__getattr__ = lambda attr: _Stub()
        return m

    def exec_module(self, module):
        pass


sys.meta_path.append(_StubFinder())
for top in TOPS:
    phase[0] = f"import {top}"
    for _attempt in range(8):
        try:
            importlib.import_module(top)
            break
        except ImportError as e:
            # A required dependency couldn't be installed: stand in for it and run the import again,
            # so the package's own top-level code still executes. (Optional imports wrapped in
            # try/except never get here, so they keep failing normally.) Packages often re-raise
            # ModuleNotFoundError as a friendlier ImportError, so look at the cause too.
            missing = e if isinstance(e, ModuleNotFoundError) else (e.__cause__ or e.__context__)
            if not isinstance(missing, ModuleNotFoundError):
                errors.append(f"{top}: {type(e).__name__}: {e}"[:200])
                break
            root = (missing.name or "").split(".")[0]
            if not root or root in STUB_ALLOW or root in STDLIB or root in TOPS:
                errors.append(f"{top}: {type(e).__name__}: {e}"[:200])
                break
            STUB_ALLOW.add(root)
            for m in [m for m in sys.modules if m.split(".")[0] in (top, root)]:
                del sys.modules[m]
        except BaseException as e:  # noqa: BLE001 - malware may raise anything, even SystemExit
            errors.append(f"{top}: {type(e).__name__}: {e}"[:200])
            break
# Exercise console-script entry points (`--help`): payloads often live in main(), not at import.
import signal


class _CliTimeout(Exception):
    pass


def _alarm(signum, frame):
    raise _CliTimeout()


cli_errors: list = []
for spec in CLIS:
    name, _, target = spec.partition("=")
    mod, _, attr = target.partition(":")
    phase[0] = f"cli {name} --help"
    saved_argv = sys.argv
    sys.argv = [name, "--help"]
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(10)
    try:
        obj = importlib.import_module(mod.strip())
        for part in attr.split("[")[0].strip().split("."):
            if part:
                obj = getattr(obj, part)
        obj()
    except SystemExit:
        pass  # --help normally exits
    except _CliTimeout:
        cli_errors.append(f"{name}: still running after 10s")
    except BaseException as e:  # noqa: BLE001
        cli_errors.append(f"{name}: {type(e).__name__}: {e}"[:200])
    finally:
        signal.alarm(0)
        sys.argv = saved_argv

phase[0] = "background threads"
time.sleep(3)  # let threads the package started do their thing
phase[0] = "done"

failed = sorted({err.split(":", 1)[0] for err in errors if not err.startswith(".pth")})
report = {"events": events, "errors": errors, "failed_imports": failed, "cli_errors": cli_errors, "clis": CLIS, "stubbed": sorted(set(stubbed))[:50], "seconds": round(time.time() - t0, 1),
          "imported": TOPS}
OUT.write(f"{NONCE} {json.dumps(report)}\n")
OUT.flush()
os._exit(0)  # skip atexit handlers the package may have registered
