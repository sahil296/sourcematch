#!/bin/sh
# Runs before every shell command Claude Code executes.
# Exits within milliseconds unless the command looks like a Python package install;
# only then does it start sourcematch to check the packages (and block malware).
# If uv is missing or sourcematch can't run, it follows your policy: strict blocks, balanced warns.
input=$(cat)
printf '%s' "$input" | grep -qE '(^|[^[:alnum:]_])(pip[0-9.]*|uv|uvx|poetry|pipx|pdm|pipenv|pip-sync)([^[:alnum:]_]|$)' || exit 0
strict() {
  [ "${SOURCEMATCH_POLICY:-}" = strict ] && return 0
  [ -n "${SOURCEMATCH_POLICY:-}" ] && [ "${SOURCEMATCH_POLICY}" != balanced ] && return 0
  for f in "${SOURCEMATCH_HOME:-$HOME/.sourcematch}/policy.json" ./.sourcematch.json; do
    [ -f "$f" ] && grep -Eq '"mode"[[:space:]]*:[[:space:]]*"strict"' "$f" && return 0
  done
  return 1
}
cant_check() {
  why="sourcematch couldn't check this install: $1"
  if strict; then
    printf '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "%s (strict policy)"}, "systemMessage": "%s (strict policy)"}\n' "$why" "$why"
  else
    printf '{"systemMessage": "%s"}\n' "$why"
  fi
  exit 0
}
command -v uvx >/dev/null 2>&1 || cant_check "uv is not installed (https://docs.astral.sh/uv/)"
out=$(printf '%s' "$input" | uvx --from "git+https://github.com/sahil296/sourcematch@v0.7.0" sourcematch hook)
rc=$?
[ -n "$out" ] && { printf '%s\n' "$out"; exit 0; }
[ "$rc" -ne 0 ] && cant_check "it failed to start (exit $rc)"
exit 0
