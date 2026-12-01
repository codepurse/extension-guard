# Shared checks for both root-only macOS installer entry points.

dest="/Library/Application Support/ExtensionGuard"
app="/Applications/Extension Guard.app"

# Report a failed preflight or install action without continuing.
fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

# Require a root-owned directory or regular file. The stock /Applications
# directory may allow writes by the macOS administrator group.
trusted_path() {
  local path="$1" type="$2" allow_admin="${3:-no}" uid gid mode
  [[ ! -L "$path" ]] || fail "Refusing symbolic link at $path"
  case "$type" in
    dir) [[ -d "$path" ]] || fail "Expected a directory at $path" ;;
    file) [[ -f "$path" ]] || fail "Expected a regular file at $path" ;;
  esac
  read -r uid gid mode < <(/usr/bin/stat -f '%u %g %Lp' -- "$path")
  [[ "$uid" == 0 ]] || fail "Expected root ownership at $path"
  (( (8#$mode & 002) == 0 )) || fail "Unexpected write access at $path"
  if (( (8#$mode & 020) != 0 )); then
    [[ "$allow_admin" == yes && "$gid" == 80 ]] || fail "Unexpected group write access at $path"
  fi
}

# Check the parent directories before acting on paths beneath them.
trusted_install_parents() {
  trusted_path "/Library" dir
  trusted_path "/Library/Application Support" dir yes
  trusted_path "/Applications" dir yes
}

# Only an installed Extension Guard bundle may be replaced or removed.
trusted_installed_app() {
  if [[ -e "$app" || -L "$app" ]]; then
    trusted_path "$app" dir
    trusted_path "$app/Contents" dir
    trusted_path "$app/Contents/Info.plist" file
    [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Contents/Info.plist")" == com.wails.extension-guard-status ]] ||
      fail "Another application occupies $app"
  fi
}
