#!/usr/bin/env python3
"""
test_mcp.py - end-to-end: start `sourcematch-mcp` as a real subprocess and talk to it
over stdio with the official MCP client, the same way Claude Code does.

    python3 tests/test_mcp.py
"""
import asyncio
import json
import os
import shutil
import sys

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

EXPECTED_TOOLS = {"check_package", "check_requirements", "score_code", "check_local_wheel",
                  "lookup_advisories", "scan_history", "update_sources", "diagnose_network", "check_project", "deep_check"}


def payload(result) -> dict:
    if getattr(result, "structured_content", None):
        sc = result.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) else sc
    return json.loads(result.content[0].text)


async def main() -> int:
    cmd = shutil.which("sourcematch-mcp") or os.path.join(os.path.dirname(sys.executable), "sourcematch-mcp")
    params = StdioServerParameters(command=cmd, args=[], env={**os.environ})
    failures = 0

    def check(name, cond, detail=""):
        nonlocal failures
        failures += not cond
        print(f"  {'PASS' if cond else 'FAIL'}  {name}{('  -> ' + detail) if detail else ''}")

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as s:
            init = await s.initialize()
            print(f"connected: {init.server_info.name} {init.server_info.version}")
            tools = {t.name: t for t in (await s.list_tools()).tools}
            check("all tools listed", EXPECTED_TOOLS <= set(tools), str(sorted(tools)))
            check("tools have descriptions", all(t.description for t in tools.values()))
            check("check_package is read-only", tools["check_package"].annotations.read_only_hint is True)

            r = payload(await s.call_tool("score_code", {"code": "import base64\nexec(base64.b64decode('eA=='))"}))
            check("score_code flags embedded payload", r["verdict"] == "SUSPICIOUS", f"score={r['score']}")
            r = payload(await s.call_tool("score_code", {"code": "import json\ndef f(p):\n    return json.load(open(p))"}))
            check("score_code passes clean code", r["verdict"] == "OK", f"score={r['score']}")

            r = payload(await s.call_tool("check_package", {"name": "requests"}))
            check("check_package requests -> MATCH", r["verdict"] == "MATCH",
                  f"{r['package']}=={r['version']} files={r['files_checked']} prov={r.get('provenance')}")

            r = payload(await s.call_tool("check_package", {"name": "setuptools"}))
            check("check_package setuptools -> MATCH (generated .pth explained)", r["verdict"] == "MATCH",
                  str(r["flagged_files"]))

            r = payload(await s.call_tool("check_requirements",
                                          {"requirements_text": "flask==3.1.3\nurllib3\n# comment\n"}))
            check("check_requirements", r["summary"].get("MATCH") == 2, str(r["summary"]))

            r = payload(await s.call_tool("check_package", {"name": "this-package-does-not-exist-zz9"}))
            check("unknown package -> UNVERIFIED, not crash", r["verdict"] == "UNVERIFIED", (r["error"] or "")[:60])

            trojan = os.environ.get("TROJAN_WHEEL")
            if trojan:
                r = payload(await s.call_tool("check_local_wheel", {
                    "wheel_path": trojan, "repo_url": "https://github.com/psf/requests", "tag": "v2.34.2"}))
                check("check_local_wheel catches trojan", r["verdict"] == "MISMATCH",
                      f"{len(r['flagged_files'])} flagged")

            import tempfile, pathlib
            proj = pathlib.Path(tempfile.mkdtemp())
            (proj / "requirements.txt").write_text("flask==3.1.3\nidna\n")
            r = payload(await s.call_tool("check_project", {"path": str(proj)}))
            check("check_project finds requirements.txt", r.get("source") == "requirements.txt"
                  and r["summary"].get("MATCH") == 2, str(r.get("summary")))

            r = payload(await s.call_tool("scan_history", {"limit": 5}))
            check("scan_history records scans", r["stats"]["scans"] >= 3, str(r["stats"]["by_verdict"]))

            r = payload(await s.call_tool("lookup_advisories", {"name": "requests", "version": "2.19.0"}))
            check("lookup_advisories responds (ok or graceful error)", "ok" in r,
                  f"{len(r.get('vulnerabilities', []))} vulns" if r.get("ok") else r.get("error", "")[:70])

            r = payload(await s.call_tool("update_sources", {}))
            check("update_sources responds", "rules" in r and "now_active" in r,
                  json.dumps(r["rules"])[:90])

    print(f"\n{'ALL PASSED' if not failures else f'{failures} FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
