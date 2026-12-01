#!/bin/sh
# Refuses keys, tokens and personal home-folder paths in what git would commit.
# Staged files by default; --all checks every tracked file.
# Enable once per clone: git config core.hooksPath .githooks
set -u

secrets='BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|npm_[A-Za-z0-9]{36}|(^|[^A-Za-z0-9])sk-(ant-|proj-)?[A-Za-z0-9_-]{24,}|xox[abpr]-[A-Za-z0-9-]{10,}'
paths='/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9._-]+'
placeholders='/(Users|home)/(user|u|runner|me|you|name|example|someone|USER|<[^>]*>)/|[A-Za-z]:\\{1,2}Users\\{1,2}(user|runneradmin|USER)([^A-Za-z0-9._-]|$)'

scan_file() {
  mode=$1
  f=$2
  [ -n "$f" ] || return 0
  case "$f" in
    scripts/check-secrets.sh|tests/fixtures/*) return 0 ;;
  esac
  tmp=$(mktemp) || return 1
  trap 'rm -f "$tmp"' EXIT
  if [ "$mode" = all ]; then
    { [ -f "$f" ] && [ ! -L "$f" ]; } || return 0
    cat -- "$f" > "$tmp" || { echo >&2 "check-secrets: cannot read $f"; return 1; }
  else
    case $(git ls-files -s -- ":(literal)$f") in 160000*) return 0 ;; esac
    git show ":$f" > "$tmp" || { echo >&2 "check-secrets: cannot read $f"; return 1; }
  fi
  hits=$(grep -nIE "$secrets" "$tmp")
  [ $? -le 1 ] || { echo >&2 "check-secrets: grep failed on $f"; return 1; }
  raw=$(grep -noIE "$paths" "$tmp")
  [ $? -le 1 ] || { echo >&2 "check-secrets: grep failed on $f"; return 1; }
  if [ -n "$raw" ]; then
    path_hits=$(printf '%s\n' "$raw" | grep -vE "$placeholders")
    [ -z "$path_hits" ] || hits=$(printf '%s\n%s' "$hits" "$path_hits" | sed '/^$/d')
  fi
  if [ -n "$hits" ]; then
    printf '%s\n' "$hits" | cut -c1-200 | while IFS= read -r line; do
      printf '%s:%s\n' "$f" "$line"
    done
    return 1
  fi
  return 0
}

if [ "${1:-}" = "--scan-file" ]; then
  scan_file "$2" "${3:-}"
  exit $?
fi

list=$(mktemp) || exit 2
trap 'rm -f "$list"' EXIT
if [ "${1:-}" = "--all" ]; then
  mode=all
  git ls-files -z > "$list" || { echo >&2 "check-secrets: git ls-files failed"; exit 2; }
else
  mode=staged
  git diff --cached --name-only -z --diff-filter=ACMR > "$list" || { echo >&2 "check-secrets: git diff failed"; exit 2; }
fi

if ! xargs -0 -n1 sh "$0" --scan-file "$mode" < "$list"; then
  echo >&2 "check-secrets: the lines above look like a key, a token or a personal path (or a file could not be read)."
  echo >&2 "Replace them with a placeholder (sk-test, /home/user/...), or commit with --no-verify if they are fakes."
  exit 1
fi
