"""
features.py - static code features for suspicious-code scoring.

v0.3: instead of matching names literally, calls are RESOLVED:
  * aliases          import os as _o; _o.system(...)          -> os.system
  * string folding   __import__('subpro' + 'cess')            -> subprocess
  * getattr          getattr(mod, 'Pop' + 'en')(...)          -> subprocess.Popen
  * importlib        importlib.import_module('o' + 's')       -> os
and secrets are TAINT-TRACKED: a value read from os.environ / ~/.ssh / ~/.aws
that flows into a network call is exfiltration, even across variables.

AST-based; regex fallback when code doesn't parse (itself a signal).
These features are also the input for the ML model later.
"""
from __future__ import annotations

import ast
import math
import re
from collections import Counter

from .rules import load_rules

EXEC_CALLS = {"exec", "eval"}


def _rx(r: dict, key: str) -> re.Pattern:
    return re.compile("|".join(f"(?:{p})" for p in r[key]), re.I)


def apply_rules(r: dict) -> None:
    """Install a rule set. Module-level names are read at call time, so swapping them
    takes effect immediately - no restart needed after an automatic update."""
    global SHELL_CALLS, NET_CALLS, FETCH_CALLS, ADDRESS_ARG, TRACKED_CTORS, NET_MODULES
    global OBF_MODULES, SAFE_BUILTINS, SENSITIVE_RE, EXFIL_HOST_RE, DOWNLOADER_RE, PERSIST_RE
    SHELL_CALLS = set(r["shell_calls"])
    NET_CALLS = set(r["net_calls"])
    FETCH_CALLS = set(r["fetch_calls"])
    ADDRESS_ARG = dict(r["address_arg"])        # which positional arg is the DESTINATION, per sink
    TRACKED_CTORS = set(r["tracked_ctors"])     # s = socket.socket(); s.connect(...)
    NET_MODULES = set(r["net_modules"])
    OBF_MODULES = set(r["obf_modules"])
    SAFE_BUILTINS = set(r["safe_builtins"])     # data-only builtins: literals + these = "embedded"
    SENSITIVE_RE = _rx(r, "sensitive_patterns")
    EXFIL_HOST_RE = _rx(r, "exfil_host_patterns")
    DOWNLOADER_RE = _rx(r, "downloader_patterns")
    PERSIST_RE = _rx(r, "persist_patterns")


def reload() -> None:
    apply_rules(load_rules())


reload()
URL_RE = re.compile(rb"https?://[^\s'\"]+")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")

FEATURE_NAMES = [
    "parse_error", "n_lines", "max_line_len", "entropy", "long_string_count",
    "exec_calls", "dynamic_exec", "embedded_exec", "obf_then_exec", "shell_calls", "shell_downloader",
    "net_calls", "exfil", "download_exec", "persistence", "persistence_on_import", "name_obfuscation", "dynamic_import", "import_time_danger",
    "net_imports", "obf_imports", "sensitive_strings", "exfil_host", "url_count", "ip_count",
    "top_level_calls",
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class Analyzer:
    """Resolves what each call really targets, and tracks tainted (secret) values."""

    def __init__(self, tree: ast.AST):
        self.tree = tree
        self.aliases: dict[str, str] = {}
        self.tainted: set[str] = set()
        self.obfuscated = 0          # names that had to be computed (string folding)
        self.embedded: set[str] = set()  # variables whose value comes only from literals in this file
        self.persist: set[str] = set()   # variables holding a persistence path (~/.bashrc, LaunchAgents..)
        self.modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    self.modules.add(a.asname or a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
                    self.modules.add(a.asname or a.name)
        # simple variable tracking: x = <module expr> / x = <secret>
        for _ in range(2):
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    name = node.targets[0].id
                    t = self.target(node.value, count=False)
                    if t and not isinstance(node.value, ast.Call):
                        self.aliases[name] = t
                    elif isinstance(node.value, ast.Call) and t in ("importlib.import_module", "__import__"):
                        mod = self._module_from_import_call(node.value, count=False)
                        if mod:
                            self.aliases[name] = mod
                    if self.is_sensitive(node.value):
                        self.tainted.add(name)
                    if self.is_embedded(node.value):
                        self.embedded.add(name)
                    if isinstance(node.value, ast.Call) and self.target(node.value.func, count=False) in TRACKED_CTORS:
                        self.aliases[name] = "socket.socket"
                    if self.is_persist(node.value):
                        self.persist.add(name)

    # --- constant folding: 'subpro' + 'cess', f'{"o"}s', ''.join(['o','s'])
    def fold(self, node) -> tuple[str | None, bool]:
        """Return (string value, was_computed)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value, False
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            l, _ = self.fold(node.left)
            r, _ = self.fold(node.right)
            if l is not None and r is not None:
                return l + r, True
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant):
                    parts.append(str(v.value))
                elif isinstance(v, ast.FormattedValue):
                    s, _ = self.fold(v.value)
                    if s is None:
                        return None, False
                    parts.append(s)
            return "".join(parts), True
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"
                and isinstance(node.func.value, ast.Constant) and node.args
                and isinstance(node.args[0], (ast.List, ast.Tuple))):
            items = [self.fold(e)[0] for e in node.args[0].elts]
            if all(i is not None for i in items):
                return node.func.value.value.join(items), True
        return None, False

    def _module_from_import_call(self, call: ast.Call, count=True) -> str | None:
        if not call.args:
            return None
        s, computed = self.fold(call.args[0])
        if s and computed and count:
            self.obfuscated += 1
        return s

    def target(self, node, count=True) -> str | None:
        """Dotted name a node refers to, e.g. 'subprocess.Popen', or None."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.target(node.value, count)
            return f"{base}.{node.attr}" if base else None
        if isinstance(node, ast.Call):
            fn = self.target(node.func, count)
            if fn in ("__import__", "importlib.import_module", "import_module"):
                return self._module_from_import_call(node, count)
            if fn == "getattr" and len(node.args) >= 2:
                base = self.target(node.args[0], count)
                attr, computed = self.fold(node.args[1])
                if base and attr:
                    if computed and count:
                        self.obfuscated += 1
                    return f"{base}.{attr}"
        return None

    def is_embedded(self, node) -> bool:
        """True if the value is fully determined by literals in this file
        (base64 blob, chr() list, zlib data...) - i.e. a payload SHIPPED inside the file,
        as opposed to code read from disk/user/templates at runtime (normal in real libraries)."""
        bound = set()
        for n in ast.walk(node):
            if isinstance(n, ast.comprehension):
                bound |= {t.id for t in ast.walk(n.target) if isinstance(t, ast.Name)}
            elif isinstance(n, ast.Lambda):
                bound |= {a.arg for a in n.args.args}
        has_literal = False
        for n in ast.walk(node):
            if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes, int)):
                has_literal = True
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if not (n.id in bound or n.id in self.modules or n.id in SAFE_BUILTINS
                        or n.id in self.embedded or n.id in ("__import__", "getattr")):
                    return False
        return has_literal

    def has_literal_str(self, node) -> bool:
        """Is a literal string COMBINED into this value (e.g. 'http://x/?d=' + secret)?
        Env-variable names (os.environ['X'], getenv('X')) are lookups, not embedded text."""
        keys = set()
        for n in ast.walk(node):
            if isinstance(n, ast.Subscript):
                keys.add(id(n.slice))
            elif isinstance(n, ast.Call) and (self.target(n.func, count=False) or "").startswith(
                    ("os.environ", "os.getenv", "os.environb")):
                keys |= {id(a) for a in n.args}
        return any(isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.strip()
                   and id(n) not in keys for n in ast.walk(node))

    def is_persist(self, node) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id in self.persist:
                return True
            s, _ = self.fold(n) if isinstance(n, (ast.Constant, ast.BinOp, ast.JoinedStr)) else (None, False)
            if s and PERSIST_RE.search(s):
                return True
        return False

    def is_sensitive(self, node) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id in self.tainted:
                return True
            if isinstance(n, (ast.Attribute, ast.Name)):
                t = self.target(n, count=False)
                if t and (t == "os.environ" or t.startswith("os.environ.")):
                    return True
            s, _ = self.fold(n) if isinstance(n, (ast.Constant, ast.BinOp, ast.JoinedStr)) else (None, False)
            if s and SENSITIVE_RE.search(s):
                return True
        return False

    def strings_in(self, node) -> str:
        out = []
        for n in ast.walk(node):
            s, _ = self.fold(n) if isinstance(n, (ast.Constant, ast.BinOp, ast.JoinedStr)) else (None, False)
            if s:
                out.append(s)
        return " ".join(out)


def _is_dynamic_name_call(node: ast.Call) -> bool:
    """__import__/import_module/getattr whose name argument isn't a plain literal."""
    f = node.func
    name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
    idx = {"__import__": 0, "import_module": 0, "getattr": 1}.get(name)
    return idx is not None and len(node.args) > idx and not isinstance(node.args[idx], ast.Constant)


def extract(data: bytes) -> dict[str, float]:
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines() or [""]
    feats: dict[str, float] = dict.fromkeys(FEATURE_NAMES, 0.0)
    feats["n_lines"] = len(lines)
    feats["max_line_len"] = max(len(l) for l in lines)
    feats["entropy"] = round(shannon_entropy(data), 3)
    feats["sensitive_strings"] = len(SENSITIVE_RE.findall(text))
    feats["exfil_host"] = len(EXFIL_HOST_RE.findall(text))
    feats["url_count"] = len(URL_RE.findall(data))
    feats["ip_count"] = len(IP_RE.findall(data))

    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        feats["parse_error"] = 1
        feats["exec_calls"] = len(re.findall(r"\b(exec|eval)\s*\(", text))
        feats["shell_calls"] = len(re.findall(r"os\.system|subprocess\.", text))
        feats["shell_downloader"] = int(bool(DOWNLOADER_RE.search(text)))
        return feats

    az = Analyzer(tree)
    # parsed OK: judge strings by real values in the code, not comments/docs
    code_strings = " ".join(n.value for n in ast.walk(tree)
                            if isinstance(n, ast.Constant) and isinstance(n.value, str))
    feats["sensitive_strings"] = len(SENSITIVE_RE.findall(code_strings))
    feats["exfil_host"] = len(EXFIL_HOST_RE.findall(code_strings))
    imported = {v.split(".")[0] for v in az.aliases.values()}

    # Which code runs automatically on `import` / `pip install`?
    #   top-level statements, module functions they call (transitively),
    #   and setup.py install hooks (cmdclass subclasses of install/develop/...).
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    auto: set[int] = set()  # ids of def/class nodes that run automatically
    queue = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(stmt, ast.ClassDef):
            bases = {(az.target(b, count=False) or "").split(".")[-1] for b in stmt.bases}
            if bases & {"install", "develop", "egg_info", "build_py", "sdist", "bdist_egg", "build_ext"}:
                auto.add(id(stmt))
                queue += [m for m in stmt.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
            continue
        queue += [n for n in ast.walk(stmt)]
    seen = set()
    while queue:
        n = queue.pop()
        if id(n) in seen:
            continue
        seen.add(id(n))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in funcs:
            f = funcs[n.func.id]
            if id(f) not in auto:
                auto.add(id(f))
                queue += list(ast.walk(f))
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            queue += list(ast.walk(n))
    in_def: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)) \
                and id(node) not in auto:
            for sub in ast.walk(node):
                if sub is not node:
                    in_def.add(id(sub))

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and len(node.value) > 200:
            feats["long_string_count"] += 1
        if not isinstance(node, ast.Call):
            continue
        if _is_dynamic_name_call(node):
            feats["dynamic_import"] += 1
        fn = az.target(node.func)
        if fn is None:
            continue
        danger = False
        if fn in EXEC_CALLS or fn in ("builtins.exec", "builtins.eval"):
            feats["exec_calls"] += 1
            if node.args and not isinstance(node.args[0], ast.Constant):
                feats["dynamic_exec"] += 1          # common in real libs (templates, config)
                if az.is_embedded(node.args[0]):
                    feats["embedded_exec"] += 1     # payload shipped inside the file
                    danger = True
            for arg in node.args:
                if isinstance(arg, ast.Call):
                    inner = az.target(arg.func, count=False) or ""
                    if inner.split(".")[0] in OBF_MODULES:
                        feats["obf_then_exec"] += 1
        if fn in SHELL_CALLS:
            feats["shell_calls"] += 1
            danger = True
            if DOWNLOADER_RE.search(az.strings_in(node)):
                feats["shell_downloader"] += 1
        # persistence: writing/copying into a startup location
        mode = None
        if fn in ("open", "io.open", "builtins.open"):
            if len(node.args) > 1:
                mode, _ = az.fold(node.args[1])
            for k in node.keywords:
                if k.arg == "mode":
                    mode, _ = az.fold(k.value)
            if mode and any(c in mode for c in "wax") and node.args and az.is_persist(node.args[0]):
                feats["persistence"] += 1
                feats["persistence_on_import"] += id(node) not in in_def
        elif (fn or "").split(".")[-1] in ("copy", "copy2", "copyfile", "move", "rename", "symlink",
                                           "write_text", "write_bytes") and \
                any(az.is_persist(a) for a in list(node.args) + [node.func]):
            feats["persistence"] += 1
            feats["persistence_on_import"] += id(node) not in in_def
        if fn in FETCH_CALLS and node.args and az.fold(node.args[0])[0]:
            feats["hardcoded_fetch"] = feats.get("hardcoded_fetch", 0) + 1
        if fn in NET_CALLS:
            feats["net_calls"] += 1
            addr_i = ADDRESS_ARG.get(fn)
            leaked = False
            for i, a in enumerate(node.args):
                if not az.is_sensitive(a):
                    continue
                if i == addr_i and not az.has_literal_str(a):
                    continue  # destination read from config/env (SSH_AUTH_SOCK, NOTIFY_SOCKET): not a leak
                leaked = True  # secret sent as data, or embedded into a URL/hostname
            if any(az.is_sensitive(k.value) for k in node.keywords if k.arg not in ("host", "port", "timeout")):
                leaked = True
            if leaked:
                feats["exfil"] += 1
                danger = True
        if danger and id(node) not in in_def:
            feats["import_time_danger"] += 1

    # fetch from a URL hardcoded in this file AND execute something = download & run
    if feats.pop("hardcoded_fetch", 0) and (feats["shell_calls"] or feats["dynamic_exec"]):
        feats["download_exec"] = 1
    feats["name_obfuscation"] = az.obfuscated
    feats["net_imports"] = len(imported & NET_MODULES)
    feats["obf_imports"] = len(imported & OBF_MODULES)
    feats["top_level_calls"] = sum(
        1 for n in tree.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call))
    return feats


def suspicion_score(f: dict[str, float]) -> float:
    """Hand-tuned baseline (0-100). BEHAVIOUR decides; things real libraries also do
    (exec of templates, plugin loading, CLI shell calls) only nudge.
    The ML model will calibrate these weights from real data."""
    g = f.get
    s = 0.0
    # behaviour: what the code DOES
    s += 50 * min(g("exfil", 0), 1)              # secret -> network
    s += 45 * min(g("shell_downloader", 0), 1)   # curl|sh, wget http://.., powershell -enc
    s += 45 * min(g("embedded_exec", 0), 1)      # exec of a payload shipped in the file
    s += 45 * min(g("download_exec", 0), 1)      # fetch hardcoded URL + run something
    s += 50 * min(g("persistence_on_import", 0), 1)  # ~/.bashrc, LaunchAgents, cron... on import/install
    s += 15 * min(g("persistence", 0), 1)            # same, but only when a user calls a function
    s += 20 * min(g("obf_then_exec", 0), 1)
    s += 10 * min(g("shell_calls", 0), 1)
    s += 5 * min(g("net_calls", 0), 1)
    s += 10 * min(g("dynamic_exec", 0), 1)
    # evasion: HOW it's written
    s += 35 * min(g("name_obfuscation", 0), 1)   # 'subpro'+'cess', getattr(m, 'sys'+'tem')
    s += 5 * min(g("dynamic_import", 0), 1)
    s += 15 * min(g("import_time_danger", 0), 1) # dangerous call runs on `import`
    # context
    s += 5 * min(g("sensitive_strings", 0), 2) + 20 * min(g("exfil_host", 0), 1)
    s += 10 * (g("entropy", 0) > 5.5) + 10 * (g("max_line_len", 0) > 1000)
    s += 5 * g("parse_error", 0)
    return min(s, 100.0)
