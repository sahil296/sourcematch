# sourcematch

**Know that the Python package you're installing is the code you think it is.**

You read a project's code on GitHub, but `pip install` gives you whatever was uploaded to PyPI.
Nothing checks that the two match, and that gap is where supply-chain attacks hide.
sourcematch checks it for you, in your terminal or right inside Claude.

## Install

**Claude Code**: one command, installed straight from this repo:

```
/plugin install sourcematch --marketplace sahil296/sourcematch
```

Needs [uv](https://docs.astral.sh/uv/getting-started/installation/) (`curl -LsSf https://astral.sh/uv/install.sh | sh`).

**Claude Desktop**: download **[sourcematch.mcpb](https://github.com/sahil296/sourcematch/releases/latest/download/sourcematch.mcpb)** and double-click it.

**Terminal**:

```
uv tool install git+https://github.com/sahil296/sourcematch
```

## Use

**In Claude**, just ask:

> *"Is it safe to add `httpx`?"* · *"Check the dependencies of this project."* · *"Is `colourama` legit?"*

With the Claude Code plugin, Claude also checks packages on its own before it installs them.

**In a terminal**, run it in your project folder:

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
Detection tests: **0 false alarms across ~9,500 real-world files**, and every attack caught in the
randomized and hand-written attack suites ([tests/](tests/)).

## Development

```
git clone https://github.com/sahil296/sourcematch && cd sourcematch
uv venv && uv pip install -e .
python tests/test_package.py        # unit tests
python tests/holdout_attacks.py     # hand-written attacks
python tests/fuzz_lab.py            # random attacks, new seed each run
python tests/real_world_fp.py       # false alarms on real packages
python tests/test_mcp.py            # MCP server end to end
```

**Releasing:** bump the version (the tests check that every copy of it matches), then push a tag such as `v0.3.0`.
GitHub Actions runs the tests, builds `sourcematch.mcpb`, signs it, and publishes the release.

**Updating detection rules:** edit [`rules.json`](src/sourcematch/rules.json), raise its `version`, add a matching case to
`tests/holdout_attacks.py`, and push. Every install picks it up within a day.

If you find a way past it, please [open an issue](https://github.com/sahil296/sourcematch/issues).

## License

MIT
