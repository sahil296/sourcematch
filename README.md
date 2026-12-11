# sourcematch

**Know that the Python package you're installing is the code you think it is.**

You read a project's code on GitHub, but `pip install` gives you whatever was uploaded to PyPI.
Nothing checks that the two match, and that gap is where supply-chain attacks hide.
sourcematch checks it for you, in your terminal or right inside Claude.

## Install

**Claude Code**:

```
/plugin install sourcematch --marketplace sahil296/sourcematch
```

**Every other AI assistant** (Codex, Cursor, VS Code, Gemini CLI, Windsurf, Claude Desktop) with one command:

```
uvx --from git+https://github.com/sahil296/sourcematch sourcematch setup
```

It finds the assistants you have and adds sourcematch to each one, leaving their other settings alone.
Then restart them. To undo it, run the same command with `--remove`; to preview, use `--dry-run`.

Both need [uv](https://docs.astral.sh/uv/getting-started/installation/): `curl -LsSf https://astral.sh/uv/install.sh | sh`

## Use

**In your AI assistant**, just ask:

> *"Is it safe to add `httpx`?"* · *"Check the dependencies of this project."* · *"Is `colourama` legit?"*

**Automatic protection in Claude Code.** Every time the agent runs `pip install`, `uv add`, `poetry add`,
`pipx install`, `uvx`, or installs from a requirements file, sourcematch checks the packages first and
**blocks** known malware and releases that don't match their source. Unverified packages go through with a warning.
Other commands are unaffected (about 20 ms). To switch it off, set `SOURCEMATCH_HOOK=off`.

**In a terminal** (optional: `uv tool install git+https://github.com/sahil296/sourcematch`), run it in your project folder:

```
$ sourcematch
Checking 5 package(s) from requirements.txt...
  ✘ ctx 0.2.6            known malicious   known malware: GHSA-67r3-h899-9w95 Embedded Malicious Code in ctx
  ? cryptography 51.0.1  unverified        no pure-Python wheel (compiled package)
  ✔ Flask 3.1.3          match             signed build from pallets/flask
  ✔ idna 3.22            match             signed build from kjd/idna
  ✔ urllib3 2.8.0        match             signed build from urllib3/urllib3

3 verified · 1 problem(s) · 1 unverified
```

It finds your `.venv`, `requirements.txt` or `pyproject.toml` automatically. Other ways to run it:

```
sourcematch requests flask==3.1.3    # specific packages
sourcematch --env                    # everything installed in the active environment
sourcematch -v                       # file-by-file details
```

It exits with code 1 when it finds a problem, so it can block a CI build.

## What the results mean

| | Result | Meaning |
|---|---|---|
| ✔ | **match** | The release is the same code as the GitHub source. |
| ✘ | **mismatch** | The release contains code that isn't in the source, or was built from a different repo. **Don't install.** |
| ✘ | **known malicious** | Reported as malware ([OSV.dev](https://osv.dev) / OpenSSF). **Never install.** |
| ? | **unverified** | Couldn't be checked: compiled package, or no GitHub repo/tag. Not proof of safety. |

## How it works

1. Downloads the release from PyPI and checks its hash.
2. Clones the matching git tag from GitHub and compares every file, while ignoring normal build output (version files, generated `.pth` files).
3. Checks [OSV.dev](https://osv.dev) for known malware and vulnerabilities, and PyPI's [signed build records](https://peps.python.org/pep-0740/) to confirm which repo really built the file.
4. Reads any unexpected code, without running it, and scores it for malicious behaviour: stealing secrets, download-and-run, hidden payloads, startup hooks.

Everything runs on your machine. It's free, with no account and no API keys.

**It updates itself.** Malware data is refreshed every 6 hours, and detection rules once a day, straight from this repo.

## Limits

- **Compiled packages** (like `cryptography`) can't be compared file-by-file yet, so they show as *unverified*.
- **It needs a GitHub repo and a release tag.** Packages without them are *unverified*.
- **Code scoring is static analysis.** A payload that's decrypted at run time can slip past the score, but not past the release-vs-source comparison.

## Results

Run on its own dependency tree: **24 of 28 packages verified, 0 problems.** The 4 left unverified are compiled packages.
Against real malware: **150 of 150 caught.** That's 100 random packages and 50 typo-squats of popular packages
(fakes of `requests`, `pandas`, `tensorflow`…), sampled from the 12,151 PyPI entries in
[OpenSSF's malicious-packages](https://github.com/ossf/malicious-packages) database. Each was tested at the exact
version its report marks as malicious. To reproduce: `python tests/known_malware.py -n 100 --seed 1` and
`python tests/known_malware.py -n 50 --typosquats --seed 1`.

Detection tests: **0 false alarms across ~9,500 real-world files**, and every attack caught in the
randomized and hand-written attack suites ([tests/](tests/)).

If a project once shipped malware (for example a hijacked release) but the version you install is clean,
sourcematch lets it through with a warning naming the bad release.

## Development

```
git clone https://github.com/sahil296/sourcematch && cd sourcematch
uv venv && uv pip install -e .
python tests/test_package.py        # unit tests
python tests/holdout_attacks.py     # hand-written attacks
python tests/fuzz_lab.py            # random attacks, new seed each run
python tests/real_world_fp.py       # false alarms on real packages
python tests/test_mcp.py            # MCP server end to end
python tests/known_malware.py       # real malware from OpenSSF's database
```

**Layout:** the tool is in `src/`, the tests are in `tests/`, and the Claude Code plugin is in `plugin/`.

**Releasing:** bump the version in `pyproject.toml`, `src/sourcematch/__init__.py`, `plugin/.claude-plugin/plugin.json` and the tag pinned in
`plugin/.mcp.json` (a test checks they all match). Then push a tag such as `v0.4.1`.

**Updating detection rules:** edit [`rules.json`](src/sourcematch/rules.json), raise its `version`, add a matching case to
`tests/holdout_attacks.py`, and push. Every install picks it up within a day.

If you find a way past it, please [open an issue](https://github.com/sahil296/sourcematch/issues).

## License

MIT
