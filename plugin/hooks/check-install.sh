#!/bin/sh
# Runs before every shell command Claude Code executes.
# Exits within milliseconds unless the command looks like a Python package install;
# only then does it start sourcematch to check the packages (and block malware).
input=$(cat)
printf '%s' "$input" | grep -qE '(^|[^[:alnum:]_])(pip[0-9.]*|uv|uvx|poetry|pipx|pdm|pipenv|pip-sync)([^[:alnum:]_]|$)' || exit 0
if ! command -v uvx >/dev/null 2>&1; then
  echo '{"systemMessage": "sourcematch: uv is not installed, so this install was not checked. Install uv: https://docs.astral.sh/uv/"}'
  exit 0
fi
printf '%s' "$input" | uvx --from "git+https://github.com/sahil296/sourcematch@v0.6.0" sourcematch hook
