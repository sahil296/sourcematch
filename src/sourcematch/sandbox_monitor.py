"""Runs INSIDE the sandbox container (never on the host). Standalone: imports nothing from sourcematch.

    python -I -S sandbox_monitor.py SITE_DIR TOPLEVEL [...] [--cli=name=module:attr ...]   (token on stdin)

Installs a CPython audit hook, then activates SITE_DIR (running any .pth files), imports each top-level
module and runs each command's --help, recording what the code tries to do. Bait secrets are planted
in $HOME and the environment so a stealer has something to reach for.

The package must never be able to write its own verdict, so:
  * the package runs in worker threads whose call stacks hold nothing sensitive; the token, the output
    descriptor and the hook exist only in closures on the main thread, which the package can reach only
    through gc / sys._current_frames - and those calls are themselves recorded as tampering
  * every event is written out the moment it happens (raw os.write, no buffering), so evidence can't be
    taken back; the host only accepts lines carrying the token
  * the host requires an END line written by the main thread after all package code ran: if the
    package exits, crashes, blocks or kills the process first, the result is never "clean"
  * the hook only uses references captured before any package code ran, so monkeypatching builtins,
    json, os or sys can't break it
Output lines: TOKEN \\x1f E|R|END \\x1f fields... (fields escaped, separated by \\x1f, lists by \\x1e).
"""
import os
import sys
import threading
import time


def _run():  # everything sensitive lives in this frame and its closures
    _write, _str, _isinstance, _len, _tuple, _bytes = os.write, str, isinstance, len, tuple, bytes
    _getattr, _any, _sorted, _set, _repr, _type, _round, _int = getattr, any, sorted, set, repr, type, round, int
    _getframe, _time, _sleep, _exit = sys._getframe, time.time, time.sleep, os._exit
    _Thread = threading.Thread
    _ImportError, _MNFE = ImportError, ModuleNotFoundError
    import importlib
    import site
    _import_module, _addsitedir, _modules = importlib.import_module, site.addsitedir, sys.modules
    _lock = threading.Lock()
    token = sys.stdin.readline().strip()
    sys.stdin.close()
    out_fd = os.dup(1)
    os.dup2(2, 1)  # the package's prints go to stderr; out_fd is only ours

    def esc(x):
        return _str(x).replace("\\", "\\\\").replace("\n", "\\n").replace("\x1f", " ").replace("\x1e", " ")[:300]

    def emit(*fields):
        line = token + "\x1f" + "\x1f".join(esc(f) for f in fields) + "\n"
        with _lock:
            try:
                _write(out_fd, line.encode("utf-8", "replace"))
            except OSError:
                pass

    site_dir = os.path.realpath(sys.argv[1])
    args = sys.argv[2:]
    clis = [a.split("=", 1)[1] for a in args if a.startswith("--cli=")][:5]
    tops = [a for a in args if not a.startswith("--cli=")]
    # whole path components only: "pydantic" must not claim "pydantic_core", nor "six" claim "sixty"
    target_dirs = _tuple(os.path.join(site_dir, *t.split(".")) + sfx for t in tops for sfx in ("/", ".py"))
    home = os.environ.get("HOME", "/tmp/home")

    # ------------------------------------------------------------ bait
    bait = {".ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYFORSANDBOX\n",
            ".aws/credentials": "[default]\naws_access_key_id = AKIAFAKESANDBOX00000\n",
            ".git-credentials": "https://user:ghp_fakesandboxtoken@github.com\n",
            ".pypirc": "[pypi]\npassword = pypi-fake\n", ".netrc": "machine x login a password b\n"}
    for rel, text in bait.items():
        p = os.path.join(home, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    os.environ.update({"AWS_SECRET_ACCESS_KEY": "fake/sandbox/secret", "GITHUB_TOKEN": "ghp_fakesandboxtoken",
                       "OPENAI_API_KEY": "sk-fakesandbox"})

    secret_parts = (".ssh/", ".aws/", ".git-credentials", ".pypirc", ".netrc", ".npmrc", ".docker/config",
                    ".kube/", ".gnupg/", ".azure/", ".config/gcloud", "/etc/shadow", "/etc/passwd",
                    ".bash_history", ".zsh_history", "Cookies", "Login Data", "Local State", "keychain",
                    "/.env", "wallet", "Exodus", "Electrum")
    persist_parts = (".bashrc", ".zshrc", ".profile", ".bash_profile", "/cron", "crontab", ".config/autostart",
                     "LaunchAgents", "systemd/", "sitecustomize", "usercustomize", ".pth")
    shells = ("sh", "bash", "zsh", "dash", "curl", "wget", "nc", "ncat", "python", "python3", "powershell",
              "pwsh", "cmd", "osascript", "base64", "chmod")
    # Runtime code generation is normal (SQLAlchemy, attrs...); alarming when the generated code itself
    # reaches for the network, processes, secrets or more hidden code.
    risky_names = {"socket", "subprocess", "system", "popen", "Popen", "urlopen", "urllib", "requests", "http",
                   "httpx", "b64decode", "a85decode", "b85decode", "decompress", "zlib", "marshal", "exec", "eval",
                   "__import__", "import_module", "getenv", "environ", "ctypes", "connect", "getaddrinfo",
                   "gethostbyname", "spawn", "execv", "execve"}
    import ast
    _parse, _walk = ast.parse, ast.walk
    _Name, _Attr, _Imp, _ImpFrom = ast.Name, ast.Attribute, ast.Import, ast.ImportFrom

    def risky_source(src):
        try:
            tree = _parse(src)
        except (SyntaxError, ValueError):
            return False
        used = _set()
        for node in _walk(tree):
            if _isinstance(node, _Name):
                used.add(node.id)
            elif _isinstance(node, _Attr):
                used.add(node.attr)
            elif _isinstance(node, _Imp):
                used.update(a.name.split(".")[0] for a in node.names)
            elif _isinstance(node, _ImpFrom) and node.module:
                used.add(node.module.split(".")[0])
        return (used & risky_names) != _set()

    phase = ["startup"]
    guard = threading.local()
    counter = [0]

    # Frame 0 is origin/caller, 1 is the hook, 2 is the Python code that triggered the event.
    def origin():
        """First installed-code frame up the stack: (file:line, is it the package itself?)."""
        f = _getframe(2)
        while f is not None:
            fn = f.f_code.co_filename
            if fn.startswith(site_dir):
                return fn[_len(site_dir) + 1:] + ":" + _str(f.f_lineno), fn.startswith(target_dirs)
            f = f.f_back
        return "", False

    def caller():
        return _getframe(2).f_code.co_filename

    def by_package():
        """Triggered by the package's own code, directly or through the stdlib (e.g. ctypes)?"""
        return caller().startswith(target_dirs) or origin()[1]

    def add(kind, severity, detail):
        if counter[0] >= 400:
            return
        counter[0] += 1
        f = _getframe(1)
        while f is not None and f.f_code.co_filename == __file__:
            f = f.f_back  # skip our own frames to find the code responsible
        where = ""
        while f is not None:
            fn = f.f_code.co_filename
            if fn.startswith(site_dir):
                where = fn[_len(site_dir) + 1:] + ":" + _str(f.f_lineno)
                break
            f = f.f_back
        emit("E", kind, severity, detail, phase[0], where)

    def pathstr(p):
        if _isinstance(p, _bytes):
            return p.decode("utf-8", "replace")
        return p if _isinstance(p, _str) else ""

    def hook(ev, a):
        if _getattr(guard, "busy", False):
            return
        guard.busy = True
        try:
            if ev in ("socket.connect", "socket.sendto", "socket.sendmsg"):
                add("network", "high", ev + " " + _str(a[1] if _len(a) > 1 else ""))
            elif ev in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
                add("network", "high", "DNS lookup " + _str(a[0]))
            elif ev == "urllib.Request":
                add("network", "high", "HTTP " + _str(a[3] if _len(a) > 3 else "") + " " + _str(a[0]))
            elif ev in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn"):
                cmd = a[0] if ev == "os.system" else (a[1] if ev != "os.spawn" else a[2])
                if _isinstance(cmd, _bytes):
                    cmd = cmd.decode("utf-8", "replace")
                words = cmd.split() if _isinstance(cmd, _str) else [pathstr(x) for x in (cmd or [])]
                prog = words[0].rsplit("/", 1)[-1] if words else ""
                sev = "high" if prog in shells or ev == "os.system" else "medium"
                add("process", sev, "runs: " + " ".join(words)[:200])
            elif ev == "os.fork":
                add("process", "medium", "forks a child process")
            elif ev == "open":
                path, mode = pathstr(a[0]), a[1]
                flags = a[2] if _len(a) > 2 else 0
                writing = (_isinstance(mode, _str) and _any(c in mode for c in "wax+")) or \
                    (mode is None and _isinstance(flags, _int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND))
                if not path:
                    pass
                elif path.startswith("/proc/") and (path.endswith("/mem") or "/fd/" in path or path.endswith("/maps")):
                    add("evasion", "high", "opens " + path + " (can read or tamper with process memory)")
                elif _any(s in path for s in secret_parts) and not path.startswith(site_dir):
                    add("secrets", "high", ("writes " if writing else "reads ") + path)
                elif writing and _any(s in path for s in persist_parts):
                    add("persistence", "high", "writes " + path)
            elif ev in ("exec", "compile", "marshal.loads"):
                fn = caller()
                if fn.startswith("<frozen importlib") or not fn.startswith(target_dirs):
                    return  # import machinery, the stdlib and dependencies do this legitimately
                if ev == "exec":
                    code = a[0]
                    if _getattr(code, "co_filename", "").startswith("<"):
                        hits = _sorted(_set(_getattr(code, "co_names", ())) & risky_names)
                        add("dynamic-code", "high" if hits else "low",
                            "runs code built at runtime" + (" using " + ", ".join(hits[:5]) if hits else ""))
                elif ev == "compile":
                    src = a[0]
                    if _isinstance(src, (_str, _bytes)) and _len(src) > 0:
                        text = src.decode("utf-8", "replace") if _isinstance(src, _bytes) else src
                        add("dynamic-code", "high" if risky_source(text) else "low",
                            "compiles runtime string: " + _repr(text[:120]))
                else:
                    add("dynamic-code", "high", "marshal.loads (hidden bytecode)")
            elif ev in ("gc.get_objects", "gc.get_referrers", "gc.get_referents", "sys._current_frames",
                        "sys._current_exceptions"):
                if by_package():
                    add("evasion", "high", ev + " (walks the interpreter's objects; can tamper with monitoring)")
            elif ev in ("sys.settrace", "sys.setprofile", "sys.addaudithook"):
                if by_package():
                    add("evasion", "medium", ev + " (can observe or interfere with other code)")
            elif ev == "ctypes.dlopen":
                if by_package():  # common for legit reasons (terminal size...), but unobservable: not "clean"
                    add("native", "incomplete", "loads native library " + _str(a[0]) +
                        " via ctypes: what its native calls do can't be observed")
                elif a[0]:
                    add("native", "medium", "loads native library " + _str(a[0]))
            elif ev == "import" and _len(a) > 1 and _isinstance(a[1], _str) and a[1].startswith(target_dirs) \
                    and a[1].endswith((".so", ".pyd", ".dylib")):
                add("native", "incomplete", "runs compiled code from the package (" + a[1][_len(site_dir) + 1:] +
                    "): the monitor can't see what it does")
        except Exception as e:  # never lose the fact that something happened
            emit("E", "monitor", "medium", "hook error on " + _str(ev) + ": " + _type(e).__name__, phase[0], "")
        finally:
            guard.busy = False

    sys.addaudithook(hook)

    # ------------------------------------------------------------ run the package in worker threads
    errors, stubbed, stub_allow = [], [], set()
    stdlib = set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names)

    class _Stub:
        """Stand-in for a dependency that couldn't be installed, so the package's own code runs on."""
        def __getattr__(self, name):
            return self

        def __call__(self, *a, **k):
            return self

        def __iter__(self):
            return iter(())

        def __getitem__(self, key):
            return self

        def __or__(self, other):
            return self

        __ror__ = __or__

        def __mro_entries__(self, bases):
            return (object,)

    class _StubFinder:
        def find_spec(self, name, path=None, target=None):
            root = name.split(".")[0]
            if root in stub_allow and root not in stdlib:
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

    def in_worker(label, fn, wait):
        """Run package code on a fresh thread (its stack holds nothing of ours). Returns (done, error)."""
        box = {}

        def work(f=fn, b=box):
            try:
                f()
            except BaseException as e:  # noqa: BLE001 - malware may raise anything, even SystemExit
                b["e"] = e
        phase[0] = label
        t = _Thread(target=work, daemon=True)
        t.start()
        t.join(wait)
        return not t.is_alive(), box.get("e")

    t0 = _time()
    done, e = in_worker("install (.pth files)", lambda d=site_dir: _addsitedir(d), 30)
    if not done:
        errors.append(".pth: still running after 30s")
    elif e is not None:
        errors.append(".pth: " + _type(e).__name__)

    failed = []
    for top in tops:
        for _attempt in range(8):
            done, e = in_worker("import " + top, lambda m=top: _import_module(m), 60)
            if not done:
                failed.append(top)
                errors.append(top + ": import still running after 60s")
                break
            if e is None:
                break
            if _isinstance(e, _ImportError):
                # A required dependency couldn't be installed: stand in for it and import again.
                # (Optional imports wrapped in try/except never get here.)
                missing = e if _isinstance(e, _MNFE) else (e.__cause__ or e.__context__)
                root = (_getattr(missing, "name", "") or "").split(".")[0] \
                    if _isinstance(missing, _MNFE) else ""
                if root and root not in stub_allow and root not in stdlib and root not in tops:
                    stub_allow.add(root)
                    for m in [m for m in _modules if m.split(".")[0] in (top, root)]:
                        del _modules[m]
                    continue
            failed.append(top)
            errors.append(top + ": " + _type(e).__name__ + ": " + _str(e)[:150])
            break

    # Commands: payloads often live in main(), not at import.
    cli_errors = []
    for spec in clis:
        name, _, target = spec.partition("=")
        mod, _, attr = target.partition(":")

        def call(mod=mod, attr=attr, name=name):
            obj = _import_module(mod.strip())
            for part in attr.split("[")[0].strip().split("."):
                if part:
                    obj = getattr(obj, part)
            saved = sys.argv
            sys.argv = [name, "--help"]
            try:
                obj()
            except SystemExit:
                pass  # --help normally exits
            finally:
                sys.argv = saved
        done, e = in_worker("cli " + name + " --help", call, 10)
        if not done:
            cli_errors.append(name + ": still running after 10s")
        elif e is not None:
            cli_errors.append(name + ": " + _type(e).__name__)

    phase[0] = "background threads"
    _sleep(3)  # let threads the package started do their thing
    secs = _str(_round(_time() - t0, 1))
    emit("R", "\x1e".join(failed), "\x1e".join(_sorted(_set(stubbed))[:50]), "\x1e".join(errors[:20]),
         "\x1e".join(clis), "\x1e".join(cli_errors), secs)
    emit("END")
    _exit(0)  # skip atexit handlers and lingering threads the package may have registered


_run()
