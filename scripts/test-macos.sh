#!/bin/bash
# Run native tests, race detection, coverage and read-only CLI checks.
set -euo pipefail

if [[ "$(uname -s)" != Darwin || "$(id -u)" == 0 ]]; then
  echo "Run this script on macOS as a standard user without sudo." >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/extension-guard-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cd "$root"

go vet ./...
go test -count=1 -race -covermode=atomic -coverprofile="$work/coverage.out" ./...
go tool cover -func="$work/coverage.out" | awk 'END { print "Total Go statement coverage: " $NF }'
# Measure whole source files for policy, authorization, state and lifecycle.
awk -F'[: ]+' '
  NR > 1 && $1 ~ /\/(gecko_darwin|hardening_darwin|macprefs|plist|policy_darwin|trust|pause|scm_darwin|state_unix|watcher_darwin|elevate_darwin|paths_darwin|lifecycle|reconcile)\.go$/ {
    total += $3
    if ($4 > 0) covered += $3
  }
  END {
    if (total == 0) exit 1
    printf "macOS security and state statement coverage: %.1f%% (%d/%d)\n", 100 * covered / total, covered, total
    if (covered * 100 < total * 80) exit 1
  }
' "$work/coverage.out"

go build -o "$work/guard" ./cmd/guard
"$work/guard" version
"$work/guard" -config "$root/extension-ids.json" verify
"$work/guard" -config "$root/extension-ids.json" hardening
"$work/guard" -config "$root/extension-ids.json" browsers
