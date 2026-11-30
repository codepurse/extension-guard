#!/bin/bash
# Remove the installed guard after its own uninstall password check succeeds.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

if [[ "$(id -u)" != 0 ]]; then
  echo "Run with sudo installer/macos/uninstall.sh" >&2
  exit 1
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$here/common.sh"
trusted_install_parents
trusted_path "$dest" dir
trusted_path "$dest/guard" file
if [[ -e "$dest/extension-ids.json" || -L "$dest/extension-ids.json" ]]; then
  trusted_path "$dest/extension-ids.json" file
fi
trusted_installed_app

"$dest/guard" -config "$dest/extension-ids.json" uninstall-service
rm -rf "$dest" "$app"
echo "Uninstalled."
