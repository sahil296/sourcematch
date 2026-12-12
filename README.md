<div align="center">

# sourcematch

### Stop malicious Python packages *before* your AI agent installs them.

[![CI](https://github.com/sahil296/sourcematch/actions/workflows/ci.yml/badge.svg)](https://github.com/sahil296/sourcematch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

**Claude Code · Codex · Cursor · VS Code · Gemini CLI · Windsurf · Claude Desktop**

</div>

---

AI coding agents install packages all day, and one typo or made-up package name is enough to pull in malware.
Attackers know this: OpenSSF has logged **12,000+ malicious PyPI packages**, including hundreds of look-alikes of
`requests`, `pandas` and `tensorflow`.

sourcematch checks every package **before** it's installed. It confirms that the code on PyPI is the same code as
on GitHub, and it blocks anything that isn't:

```text
> pip install ctx==0.2.6

🛑 sourcematch blocked an install: ctx 0.2.6: known malware (GHSA-67r3-h899-9w95: Embedded Malicious Code in ctx)
```

```text
> uv add flask httpx

✔ sourcematch: 2 verified
```

## ⚡ Install

**Claude Code**: one command, with automatic protection on every install:

```
/plugin install sourcematch --marketplace sahil296/sourcematch
```

**Codex, Cursor, Gemini CLI, VS Code, Windsurf, Claude Desktop**: one command sets up every assistant it finds,
including automatic install blocking in Codex, Cursor and Gemini CLI:

```
uvx --from git+https://github.com/sahil296/sourcematch sourcematch setup
```

> Needs [uv](https://docs.astral.sh/uv/) (`brew install uv`, or `curl -LsSf https://astral.sh/uv/install.sh | sh`).
> `setup` leaves your other settings and hooks alone; `--dry-run` previews it and `--remove` undoes it.
> Codex asks you to approve new hooks: run `/hooks` once in Codex and trust the sourcematch hook.

## 🛡️ What it catches

| Threat | Example | Result |
|---|---|---|
| **Malicious dependency of a dependency** | `pip install nice-lib` quietly pulls in a hijacked package | 🛑 blocked (every resolved dependency is checked) |
| **Hidden install payloads** | a release adds `sitecustomize.py` or a fake `pip` command via `*.data/` | 🛑 blocked |
| **Known malware** | `ctx`, hijacked in 2022 to steal environment variables | 🛑 blocked |
| **Typo-squats** | `requesrts`, `pndas`, `tnsorflow`, `colorara` | 🛑 blocked |
| **Tampered releases** | PyPI release contains code that isn't in the GitHub source | 🛑 blocked |
| **Repo impersonation** | metadata claims `psf/requests`, but the signed build came from a different repo | 🛑 blocked |
| **Hijacked projects** | `mem8` 6.0.1 was compromised, while 6.0.0 is clean | ⚠️ allowed, with a warning |
| **Payload hidden until runtime** | encrypted or downloaded code that static checks can't read | 🛑 caught by `sourcematch deep` |
| **Can't be verified** | compiled packages, or no tag *and* no signed build record | ⚠️ allowed, flagged as *unverified* |

## 🔍 How it works

```mermaid
flowchart LR
    A[Agent runs<br/>pip install X] --> B{sourcematch}
    B --> C[PyPI release<br/>vs source commit<br/>file by file]
    B --> D[OSV.dev<br/>known malware]
    B --> E[PyPI signed<br/>build provenance]
    B --> F[Code scan<br/>secrets theft, droppers,<br/>persistence]
    C & D & E & F --> G{Verdict}
    G -->|malware or tampered| H[🛑 Block]
    G -->|clean| I[✔ Install]
    G -->|can't verify| J[⚠️ Install + warn]
```

1. **Release vs source.** It downloads the PyPI release (hash-checked), fetches the source and compares every file.
   When PyPI has a [signed build record](https://peps.python.org/pep-0740/), it uses the **exact commit** the release
   was built from, so no tag is needed. Otherwise it finds the release tag. Works with GitHub, GitLab, Codeberg and
   Bitbucket. Normal build output, like version files and generated `.pth` files, is recognised and ignored.
2. **Known malware.** It looks the package up in [OSV.dev](https://osv.dev), which includes OpenSSF's
   malicious-packages feed, and still finds malware that PyPI has already deleted.
3. **Provenance.** PyPI's [signed build records](https://peps.python.org/pep-0740/) prove which repository and
   workflow built the file. sourcematch verifies them itself with Sigstore: certificate chain, transparency-log
   entry, signature, signing identity and the file's digest. A forged or mismatched record blocks the install.
4. **Code scan.** Unexpected code is analysed (never run) for secret theft, download-and-run, embedded payloads and
   persistence, and the scanner sees through string tricks like `getattr(__import__('o'+'s'), 'sys'+'tem')`.

5. **Sandbox (on demand).** `sourcematch deep PKG` installs and imports the package inside a throwaway container
   with no network, a read-only filesystem and fake secrets as bait, then reports what it tried: network calls,
   reading keys, persistence, launching programs, running hidden code.

Everything runs **on your machine**. It's free and open source, with no account and no API key. Malware data refreshes
every 6 hours and detection rules once a day, automatically.

## 📊 Results

What each number does and doesn't show. Bounds are exact 95% confidence limits: a perfect score on
a small sample is not "100%".

| Test | Result | What it measures |
|---|---|---|
| Known malware from [OpenSSF](https://github.com/ossf/malicious-packages), 100 random samples | 100 / 100 (≥ 97.0%) | **Lookup coverage, not detection.** Most samples are already deleted from PyPI, and OSV includes the OpenSSF feed, so this shows the known-malware lookup works end to end. |
| Typo-squats of popular packages, 50 samples | 50 / 50 (≥ 94.2%) | Same: lookup coverage. |
| False alarms on real code: 4,806 files from packages never used for tuning | 0 (≤ 0.06%) | Static scanner precision on unseen code. |
| Sandbox false alarms: 35 popular packages (boto3, django, sqlalchemy, openai, ...) | 0 (≤ 8.2%) | Small sample. |
| Randomized attack lab (new seed every CI run) and 19 hand-written attacks | all caught | **Detection** of *new* tampering, but on attacks written by the author; misses found earlier were fixed, so the hand-written set is no longer a clean holdout. |

Independent malware nobody has catalogued yet is the real test, and the numbers above don't
cover it. Found something that gets past? [Open an issue](https://github.com/sahil296/sourcematch/issues).
Reproduce: `python tests/known_malware.py -n 100 --seed 1`, `python tests/real_world_fp.py --set unseen`.

## 💻 Use it directly

**In your AI assistant**, just ask: *"Is `httpx` safe to add?"*, *"Check this project's dependencies."*

**In a terminal**, after `uv tool install git+https://github.com/sahil296/sourcematch`:

```text
$ sourcematch                 # checks this project's .venv, requirements.txt or pyproject.toml
Checking 5 package(s) from requirements.txt...
  ✘ ctx 0.2.6            known malicious   known malware: GHSA-67r3-h899-9w95 Embedded Malicious Code in ctx
  ? cryptography 51.0.1  unverified        no pure-Python wheel (compiled package)
  ✔ Flask 3.1.3          match             signed build from pallets/flask
  ✔ idna 3.22            match             signed build from kjd/idna
  ✔ urllib3 2.8.0        match             signed build from urllib3/urllib3

3 verified · 1 problem(s) · 1 unverified
```

```
sourcematch requests flask==3.1.3    # specific packages
sourcematch flask --deps             # plus everything they pull in
sourcematch --env                    # everything installed in the active environment
sourcematch -v                       # file-by-file detail
sourcematch deep some-package        # run it in a locked-down container and watch what it does
sourcematch deep ./vendor/x.whl      # same, for a wheel file you already have
sourcematch doctor                   # network troubleshooting
```

It exits with code 1 when it finds a problem, so it can block a CI build. `--json` output has a
[versioned schema](docs/report-schema.md), including the SHA-256 of the exact artifact checked.

### Policy: balanced or strict

By default (**balanced**) sourcematch blocks known malware and source mismatches and warns about
anything it couldn't verify. **Strict** also blocks unverified packages, installs from URLs or other
package indexes, installs it can't parse, malware-database outages, and its own errors, timeouts or a
missing `uv`.

```bash
export SOURCEMATCH_POLICY=strict          # or put {"mode": "strict"} in ~/.sourcematch/policy.json
```

Allow a specific package you've reviewed, optionally until a date (never works for known malware):

```json
{"mode": "strict",
 "allow": [{"package": "internal-tool", "version": "2.1.0", "until": "2027-06-30", "reason": "our fork"}]}
```

A project can require strict mode with `.sourcematch.json` (`{"mode": "strict"}`), but exceptions
only count in `~/.sourcematch/policy.json`, because an AI agent can edit project files. A broken
policy file falls back to strict, never to off. Every hook decision is logged to
`~/.sourcematch/audit.jsonl`.

## ⚠️ Limits

- **Compiled packages** (like `cryptography`) can't be compared file-by-file yet, so they show as *unverified*.
  This is the open research problem the project is working on next.
- **Source must be findable.** A package needs either a signed build record on PyPI or a release tag, on GitHub,
  GitLab, Codeberg or Bitbucket. Signatures are verified locally, but which repository counts as the project's
  publisher still comes from PyPI.
- **The sandbox watches install, import and each command's `--help`.** It needs Docker or Podman (it refuses to
  run without one), and takes 10–60 s, so it isn't part of automatic blocking. Code that waits, detects
  sandboxes, or only runs for specific arguments or function calls can stay hidden. See the security model below.
- **Automatic blocking** works in Claude Code, Codex, Cursor and Gemini CLI. VS Code, Windsurf and Claude Desktop
  can call sourcematch as a tool.
- **The hook sees shell commands, not every install.** It follows `bash -c`, `eval`, `env`/`timeout`/`sudo`
  wrappers, `-r` files and lockfiles (`uv sync`, `poetry install`, `pdm install`), and flags other indexes,
  URLs and `python -c` installs. It can't see installs hidden inside a script file the agent writes and then
  runs, a `Makefile`, a Dockerfile or an IDE button. For full coverage, also run `sourcematch` in CI.
- **Dependencies are resolved without building anything** (`uv pip compile --no-build`, against PyPI). A package
  whose dependencies can only be learned by running its `setup.py` is checked itself, but not its dependencies.

<details>
<summary><b>🔒 Security model</b></summary>

**What runs where.** sourcematch never runs package code on your machine. Release-vs-source checks,
provenance and the code scanner only read files. `sourcematch deep` runs package code only inside a
container:

- package code runs as `nobody`, with no capabilities, `no-new-privileges`, a read-only filesystem,
  no network (IPv4, IPv6, DNS and cloud metadata all unreachable), no host folders except the
  installed files (read-only), and limits on processes, memory and `/tmp`
- the image is pinned by digest, and a kill timer runs as PID 1 so the container dies on schedule
  even if sourcematch crashes
- dependencies are installed from wheels only (`--only-binary :all:`), so no build script runs
- `python tests/sandbox_isolation.py` tries 16 escapes against this exact configuration

**What the monitor can and can't see.** It is a CPython audit hook inside the sandboxed process. The
package runs on threads whose stacks hold nothing of the monitor's; the token that authenticates the
report, the output channel and the hook live only on the main thread. Every event is written out the
moment it happens, so it can't be taken back, and the result is never "clean" unless the monitor
finished and wrote its end marker. Reaching the monitor's state needs `gc.get_objects` or
`sys._current_frames`, and those calls are themselves reported as tampering.
Native code (C extensions, ctypes) is invisible to an audit hook: a run where the package used it is
reported as *analysis incomplete*, never clean.

**What it doesn't defend against.** A container shares the host kernel: a package exploiting a kernel
bug from native code is out of scope. For packages you assume are hostile, run sourcematch inside a VM.
"No suspicious behaviour" means nothing suspicious happened in what was tested, not that a package is
safe.

**Updates can't weaken it.** Detection rules downloaded from this repository can only add detection;
they can't remove patterns or extend allowlists. Redirects that would drop HTTPS are refused, and
every download has a size limit.

</details>

<details>
<summary><b>🧪 Development</b></summary>

```
git clone https://github.com/sahil296/sourcematch && cd sourcematch
uv venv && uv pip install -e .
python tests/test_package.py        # unit tests
python tests/holdout_attacks.py     # hand-written attacks
python tests/fuzz_lab.py            # randomized attacks, new seed every run
python tests/real_world_fp.py       # false alarms on real packages
python tests/known_malware.py       # real malware from OpenSSF
python tests/test_mcp.py            # MCP server end to end
python tests/sandbox_isolation.py   # container escape probes (needs Docker or Podman)
```

**Layout:** `src/` holds the tool, `tests/` the test suites, and `plugin/` the Claude Code plugin (MCP server, install hook, skill).

**Releasing:** bump the version in `pyproject.toml`, `src/sourcematch/__init__.py`, `plugin/.claude-plugin/plugin.json`,
`plugin/.mcp.json` and `plugin/hooks/check-install.sh` (a test checks they all match), push, then push the tag.

**Detection rules** live in [`rules.json`](src/sourcematch/rules.json). Raise its `version` when you change it, and every
install picks up the new rules within a day.

</details>

---

<div align="center">

Found a way past it? [Open an issue](https://github.com/sahil296/sourcematch/issues). Evasions become test cases.

MIT License · Built by [Sahil Navin](https://github.com/sahil296)

</div>
