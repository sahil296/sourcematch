# Report JSON schema (version 1)

`sourcematch --json` prints a list of reports. Every report has `"schema_version": 1`.
Fields are only added within a version; removing or redefining one bumps it.

| Field | Meaning |
|---|---|
| `schema_version` | Version of this format. |
| `package`, `version` | What was checked. |
| `verdict` | `MATCH`, `MINOR_DIFFS`, `MISMATCH`, `KNOWN_MALICIOUS` or `UNVERIFIED`. |
| `sha256` | SHA-256 of the exact wheel that was analysed (checked against PyPI's digest). |
| `wheel` | File name of that wheel. |
| `repo` | Source repository the wheel was compared against. |
| `commit` | Exact source commit, when PyPI's signed build record named one. |
| `tag` | Git tag used when there was no signed commit. |
| `error` | Why the package couldn't be verified (`UNVERIFIED`). |
| `findings` | Report-level problems (repo impersonation, duplicate archive entries, unsafe paths...). |
| `files` | One entry per installed file: `path`, `status` (`MATCH`, `MODIFIED`, `NOT_IN_SOURCE`, `GENERATED`), `risk`, `source`, `note`, `score`, `features`. |
| `counts` | Number of files per status. |
| `advisories` | OSV.dev result: `ok`, `malicious`, `vulnerabilities`, or `error` when it couldn't be reached. |
| `history` | Malware found in *other* releases of this project. |
| `provenance` | PyPI signed build record (PEP 740): publishers, source repo/commit. |
| `timings` | Seconds spent per step. |
| `rules_version` | Version of the detection rules that produced this report. |

`MATCH` is only possible when every file the wheel installs (including `*.data/` scripts and
data) was compared. A malformed archive, a missing digest or an unreachable source is
`UNVERIFIED`, never `MATCH`.
