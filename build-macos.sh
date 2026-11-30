#!/bin/bash
# Build and check the native guard and status app, then stage a complete release.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
release="$root/release-macos"
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Run this build on macOS." >&2
  exit 2
fi
expected_wails="$(awk '$1 == "github.com/wailsapp/wails/v2" {print $2; exit}' "$root/go.mod")"
wails="$(command -v wails || true)"
if [[ -z "$wails" ]]; then
  go_bin="$(go env GOBIN)"
  if [[ -z "$go_bin" ]]; then
    go_path="$(go env GOPATH)"
    go_bin="${go_path%%:*}/bin"
  fi
  wails="$go_bin/wails"
fi
if [[ ! -x "$wails" ]] || [[ "$("$wails" version 2>/dev/null)" != *"$expected_wails"* ]]; then
  echo "Install the matching Wails CLI with go install github.com/wailsapp/wails/v2/cmd/wails@$expected_wails" >&2
  exit 2
fi

stage="$(mktemp -d "$root/.release-macos.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/new"

echo "== Go tests and vet =="
go -C "$root" test ./...
go -C "$root" vet ./...

echo "== Build guard =="
version="$(tr -d '[:space:]' < "$root/VERSION")"
go -C "$root" build -trimpath -ldflags "-s -w -X github.com/codepurse/extension-guard/internal/buildinfo.Version=$version" -o "$stage/new/guard" ./cmd/guard

echo "== Build status window =="
# The embedded frontend already contains its source and calls Wails at runtime.
(
  cd "$root/statusui"
  export CGO_CFLAGS="${CGO_CFLAGS:-} -mmacosx-version-min=13.0"
  export CGO_LDFLAGS="${CGO_LDFLAGS:-} -mmacosx-version-min=13.0"
  "$wails" build -clean -m -nosyncgomod -skipembedcreate -skipbindings -trimpath \
    -ldflags "-X github.com/codepurse/extension-guard/internal/buildinfo.Version=$version"
)
app="$root/statusui/build/bin/extension-guard-status.app"
test -x "$app/Contents/MacOS/extension-guard-status"
ditto "$app" "$stage/new/Extension Guard.app"
cp "$root/extension-ids.json" "$stage/new/"

if [[ -L "$release" || ( -e "$release" && ! -d "$release" ) ]]; then
  echo "Unexpected release output path: $release" >&2
  exit 1
fi
if [[ -d "$release" ]]; then
  mv "$release" "$stage/previous"
fi
if ! mv "$stage/new" "$release"; then
  if [[ -d "$stage/previous" ]]; then
    mv "$stage/previous" "$release"
  fi
  exit 1
fi

echo "Built $release"
echo "Install with sudo installer/macos/install.sh"
echo "Local builds have no Developer ID signature or notarization."
