#!/usr/bin/env bash
# Fails when a tracked file holds a private key block or a common token shape (AWS, GitHub,
# Slack, npm, Anthropic, OpenAI, and GitLab, Stripe and Google). It prints the path and line,
# never the match itself. Exit 0: nothing found; 1: a match or a bad allowlist entry; 2: git
# failed, so nothing was checked.
#
# Limits: it reads the checked-out files only, not the history, so a secret committed and then
# removed passes; and it skips files that git treats as binary.
#
# scripts/check-secrets.allow lists the paths that may match, one per line, as
# `<path> <reason>`; an entry with no reason, or for a path git does not track, fails the check.
# `#` starts a comment. Run it from inside the repository: `bash scripts/check-secrets.sh`.
set -euo pipefail

top=$(git rev-parse --show-toplevel 2>/dev/null) || top=
if [ -z "$top" ]; then
  echo "secret check: not inside a git working tree, so no file was checked; run it from the repository" >&2
  exit 2
fi
cd "$top"
allow_file=scripts/check-secrets.allow

pattern='-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----'
pattern+='|(A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}'
pattern+='|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}'
pattern+='|xox[abeposr]-[A-Za-z0-9-]{10,}|xapp-[0-9]+-[A-Za-z0-9-]{10,}'
pattern+='|hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+'
pattern+='|npm_[A-Za-z0-9]{36}'
pattern+='|sk-ant-[A-Za-z0-9_-]{20,}'
pattern+='|(^|[^A-Za-z0-9])sk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}'
pattern+='|glpat-[A-Za-z0-9_-]{20,}|(sk|rk)_live_[A-Za-z0-9]{24,}|AIza[0-9A-Za-z_-]{35}'

status=0
allowed=$'\n'
if [ -f "$allow_file" ]; then
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in '' | '#'*) continue ;; esac
    # shortcut: a path with a space cannot be listed; quote paths if one is ever needed.
    path="${line%%[[:space:]]*}"
    reason="${line#"$path"}"
    reason="${reason#"${reason%%[![:space:]]*}"}"
    if [ -z "$reason" ]; then
      echo "secret check: $allow_file:$n: $path has no reason; write \`$path <why it may match>\`" >&2
      status=1
    fi
    # The exact path git lists: `./a` or `a/` would never match a file below.
    if [ "$(git ls-files -z -- ":(literal)$path" | tr -d '\0')" != "$path" ]; then
      echo "secret check: $allow_file:$n: $path is not a tracked file; fix the path or remove the entry" >&2
      status=1
    fi
    allowed+="$path"$'\n'
  done <"$allow_file"
fi

# A file, not a command substitution: the list is NUL-separated, and git's exit code must reach us.
hits=$(mktemp)
trap 'rm -f "$hits"' EXIT
rc=0
git grep -lzIE -e "$pattern" >"$hits" || rc=$?
if [ "$rc" -gt 1 ]; then
  echo "secret check: git grep failed with exit code $rc, so no file was checked; fix the git error above and run the check again" >&2
  exit 2
fi

while IFS= read -r -d '' file; do
  case "$allowed" in *$'\n'"$file"$'\n'*) continue ;; esac
  lines=$(git grep -hnIE -e "$pattern" -- ":(literal)$file" | cut -d: -f1 | paste -sd, -)
  echo "secret check: $file:$lines: a private key block or a token; remove it, or list \`$file <reason>\` in $allow_file" >&2
  status=1
done <"$hits"

if [ "$status" -eq 0 ]; then
  echo "secret check: no private key block and no token in the tracked files"
fi
exit "$status"
