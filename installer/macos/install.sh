#!/bin/bash
# Install the local, native macOS build and start its system launch daemon.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

if [[ "$(id -u)" != 0 ]]; then
  echo "Run with sudo installer/macos/install.sh" >&2
  exit 1
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$here/common.sh"
src="$(cd "$here/../.." && pwd)/release-macos"
src_app="$src/Extension Guard.app"

# Check all artifacts and existing destinations before changing the installation.
[[ -d "$src" && ! -L "$src" && -f "$src/guard" && ! -L "$src/guard" && -x "$src/guard" &&
   -f "$src/extension-ids.json" && ! -L "$src/extension-ids.json" &&
   -d "$src_app" && ! -L "$src_app" && -x "$src_app/Contents/MacOS/extension-guard-status" ]] ||
  fail "Build artifacts are incomplete. Run bash build-macos.sh first."
trusted_install_parents
trusted_installed_app
if [[ -e "$dest" || -L "$dest" ]]; then
  trusted_path "$dest" dir
else
  install -d -m 0755 -o root -g wheel "$dest"
fi
for name in guard extension-ids.json; do
  if [[ -e "$dest/$name" || -L "$dest/$name" ]]; then
    trusted_path "$dest/$name" file
  fi
done

guard_stage="$(mktemp -d "$dest/.install.XXXXXX")"
app_stage=""
# Staging directories contain only temporary work for this invocation.
cleanup() {
  rm -rf "$guard_stage"
  if [[ -n "$app_stage" ]]; then
    rm -rf "$app_stage"
  fi
}
trap cleanup EXIT
app_stage="$(mktemp -d "/Applications/.extension-guard.XXXXXX")"
install -m 0755 -o root -g wheel "$src/guard" "$guard_stage/guard"
ditto "$src_app" "$app_stage/app"
chown -Rh root:wheel "$app_stage/app"
if [[ -f "$dest/guard" ]]; then
  cp -p "$dest/guard" "$guard_stage/previous"
fi
if [[ ! -f "$dest/extension-ids.json" ]]; then
  install -m 0644 -o root -g wheel "$src/extension-ids.json" "$guard_stage/extension-ids.json"
  mv "$guard_stage/extension-ids.json" "$dest/extension-ids.json"
fi
mv -f "$guard_stage/guard" "$dest/guard"

if ! "$dest/guard" -config "$dest/extension-ids.json" install-service; then
  if [[ -f "$guard_stage/previous" ]]; then
    mv -f "$guard_stage/previous" "$dest/guard"
  fi
  fail "Service setup failed. Review the guard error before retrying."
fi

if [[ -d "$app" ]]; then
  mv "$app" "$app_stage/previous"
fi
if ! mv "$app_stage/app" "$app"; then
  if [[ -d "$app_stage/previous" ]]; then
    mv "$app_stage/previous" "$app"
  fi
  fail "The service is installed, but the status app could not be replaced."
fi

echo "Installed to $dest"
echo "Open Extension Guard from /Applications and restart managed browsers."
