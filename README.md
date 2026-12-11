# sourcematch

**Does the package you `pip install` actually match the code on GitHub?**

Developers review code on GitHub, but `pip` installs whatever was uploaded to PyPI.
Nothing checks that those are the same. Supply-chain attackers live in that gap.
sourcematch closes it - as a CLI, and as an **MCP server** so AI coding assistants
can vet a dependency *before* adding it.

Free, no API keys, no account. Core is pure Python standard library + git.

## What it checks

| Layer | How | Catches |
|---|---|---|
| **Release vs source** | Downloads the wheel (sha256-verified), clones the git tag, compares every file | Code injected into the release that isn't in the repo (`.pth` startup hooks, extra modules, modified files) |
| **Known malware** | Live [OSV.dev](https://osv.dev) lookup (fed by OpenSSF malicious-packages) | Packages already reported as malicious (`MAL-*`) + known CVEs |
| **Provenance** | PyPI [PEP 740](https://peps.python.org/pep-0740/) signed attestations | Repo impersonation: metadata claims `psf/requests`, signed build came from another repo |
| **Code behaviour** | AST analysis with call resolution + taint tracking | Exfiltration of secrets, download-and-run, embedded payloads, persistence, obfuscated imports - even if the attacker also poisoned GitHub |

Build-time noise is handled: generated `_version.py`, version strings set by setuptools-scm,
`.pth` files written by `setup.py` (verified statement-by-statement, so a payload appended to a
real `.pth` is still caught).

## Install

```bash
git clone https://github.com/sahil296/sourcematch && cd sourcematch
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[mcp]"        # drop [mcp] if you only want the CLI
```

## CLI

```bash
sourcematch requests flask==3.1.3        # latest or pinned
sourcematch -r requirements.txt          # whole project
sourcematch --wheel x.whl --repo https://github.com/o/r --tag v1.2
sourcematch score suspicious.py -v       # score one file's code
sourcematch update                       # refresh rules + threat intel
sourcematch stats                        # history, cache, rule versions
```

Exit code is `1` on `MISMATCH` / `KNOWN_MALICIOUS`, so it can gate CI.

| Verdict | Meaning |
|---|---|
| `MATCH` | Release matches its source |
| `MINOR_DIFFS` | Small, explained differences |
| `MISMATCH` | Code not in source, or provenance conflict - **don't install** |
| `KNOWN_MALICIOUS` | Reported malware - **never install** |
| `ERROR` | Couldn't verify (no repo/tag, compiled-only, network) - **unverified, not safe** |

## MCP server (Claude Desktop, Cursor, VS Code...)

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "sourcematch": {
      "command": "/ABSOLUTE/PATH/TO/sourcematch/.venv/bin/sourcematch-mcp"
    }
  }
}
```

Tools: `check_package`, `check_requirements`, `score_code`, `check_local_wheel`,
`lookup_advisories`, `scan_history`, `update_sources`.

## Staying up to date

* **OSV advisories** are fetched live and cached for 6 hours.
* **Provenance** is cached per file (attestations never change).
* **Detection rules** live in [`rules.json`](src/sourcematch/rules.json) - data, not code.
  `sourcematch update` pulls the newest version from this repo; every update is schema-checked
  and each regex compiled (patterns that match everything are rejected) before it's used.

Data lives in `~/.sourcematch/` (override with `SOURCEMATCH_HOME`).

## Testing

```bash
python tests/test_package.py            # unit tests (offline, recorded responses)
python tests/holdout_attacks.py         # hand-written attacks, real-world techniques
python tests/fuzz_lab.py --rounds 3     # randomized attacks - new seed every run
python tests/real_world_fp.py           # false alarms across ~60 real packages
python tests/test_mcp.py                # MCP server end-to-end over stdio
```

Current results: 0 false positives across ~9,500 real-world files from 120 packages;
100% detection on the randomized suite and the hand-written holdout set.
Static analysis has limits - runtime-decrypted payloads can evade the code scorer - which is
why the release-vs-source and provenance layers exist. Found an evasion? Add it to
`tests/holdout_attacks.py` and open an issue.

## Limits

* Pure-Python wheels only (compiled wheels are skipped with `ERROR`).
* Needs a GitHub repo and a matching git tag.
* The scorer is a heuristic; an ML model trained on the
  [Datadog malicious-packages dataset](https://github.com/DataDog/malicious-software-packages-dataset) is planned.

## License

MIT
