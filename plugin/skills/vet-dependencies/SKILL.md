---
description: Vet Python dependencies for supply-chain attacks with the sourcematch tools. Use before adding, installing or upgrading a Python package (pip install, uv add, poetry add, editing requirements.txt or pyproject.toml), when reviewing a project's dependencies, or when asked whether a package is safe.
---

Installs that you run through the shell are checked automatically by a hook, which blocks malware. Use the tools for everything else: when a user asks whether a package is safe, when you're choosing between packages, or when reviewing a project:

- One package: call `check_package` with its name (and version if pinned). Before adding it to a project, pass `include_dependencies: true` so everything it pulls in is checked too.
- A whole project: call `check_project` with the project folder.
- A pasted requirements file: call `check_requirements`.

Act on the verdict:

- `MATCH` or `MINOR_DIFFS`: fine to proceed. Mention "verified against source" in one line.
- `KNOWN_MALICIOUS`: do not install. Show the advisory id and summary, and suggest the real package if the name looks like a typo-squat.
- `MISMATCH`: do not install. Show the flagged files and findings, and let the user decide.
- `UNVERIFIED`: say it could not be verified and why (compiled package, no repo, tag or signed build record). It is not proof of safety; continue only if the user agrees. If they want more assurance, offer `deep_check`.

`deep_check` runs the package inside a locked-down container and reports what it does on install and import. It takes 10-60 seconds and needs Docker or Podman, so use it only when the user asks for a deeper look, for an unverified or unfamiliar package they still want, or for a wheel file of unknown origin. Never suggest running a suspicious package outside it.

Report known vulnerabilities separately, as a reason to pick a newer version, not as malware.

Don't run the check again for a package already checked in this conversation, unless the version changed.
