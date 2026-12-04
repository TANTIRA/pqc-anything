#!/usr/bin/env bash
# Fails when a tracked file holds a private key block or a common token shape (AWS, GitHub,
# Slack, npm, Anthropic, OpenAI). It prints the path and line, never the match itself.
#
# scripts/check-secrets.allow lists the paths that may match, one per line, as
# `<path> <reason>`; an entry with no reason fails the check. `#` starts a comment.
# Run it from anywhere inside the repository: `bash scripts/check-secrets.sh`.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
allow_file=scripts/check-secrets.allow

pattern='-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----'
pattern+='|(A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}'
pattern+='|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}'
pattern+='|xox[abposr]-[A-Za-z0-9-]{10,}'
pattern+='|npm_[A-Za-z0-9]{36}'
pattern+='|sk-ant-[A-Za-z0-9_-]{20,}'
pattern+='|(^|[^A-Za-z0-9])sk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}'

status=0
allowed=$'\n'
if [ -f "$allow_file" ]; then
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    case "$line" in '' | '#'*) continue ;; esac
    # shortcut: a path with a space cannot be listed; quote paths if one is ever needed.
    path="${line%%[[:space:]]*}"
    reason="${line#"$path"}"
    reason="${reason#"${reason%%[![:space:]]*}"}"
    if [ -z "$reason" ]; then
      echo "secret check: $allow_file:$n: $path has no reason; write \`$path <why it may match>\`" >&2
      status=1
    fi
    allowed+="$path"$'\n'
  done <"$allow_file"
fi

while IFS= read -r -d '' file; do
  case "$allowed" in *$'\n'"$file"$'\n'*) continue ;; esac
  lines=$(git grep -hnIE -e "$pattern" -- ":(literal)$file" | cut -d: -f1 | paste -sd, -)
  echo "secret check: $file:$lines: a private key block or a token; remove it, or list \`$file <reason>\` in $allow_file" >&2
  status=1
done < <(git grep -lzIE -e "$pattern" || true)

if [ "$status" -eq 0 ]; then
  echo "secret check: no private key block and no token in the tracked files"
fi
exit "$status"
