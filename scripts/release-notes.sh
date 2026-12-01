#!/bin/sh
# Prints the CHANGELOG.md section of a release: sh scripts/release-notes.sh <version> [CHANGELOG.md]
# Exits 1 when the section is missing or empty (the tag was pushed before "Unreleased" was renamed).
set -eu
version=${1:?usage: release-notes.sh <version> [CHANGELOG.md]}
file=${2:-CHANGELOG.md}
notes=$(awk -v v="$version" '/^## /{ if (on) exit; if (index($0, "## " v " ") == 1) { on = 1; next } } on' "$file")
if ! printf '%s\n' "$notes" | grep -q '[^[:space:]]'; then
  echo "release-notes: $file has no non-empty '## $version' section" >&2
  exit 1
fi
printf '%s\n' "$notes"
