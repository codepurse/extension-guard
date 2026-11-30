# Extension Guard on macOS

The same program as on Windows - one codebase, with the macOS half in
`*_darwin.go` files - enforcing the same lock through what a Mac has instead of a
registry and a Service Control Manager.

**Status: experimental.** Native tests exercise the policy files, launchd
command handling, and the status window. Before relying on the guard, verify
enforcement in each supported browser on the target Mac.

## Where the policy goes

A browser on a Mac reads enterprise policy through CFPreferences, from a property
list named after its bundle identifier.

| Browser | List | Directory |
|---|---|---|
| Chrome | `com.google.Chrome.plist` | `/Library/Managed Preferences` |
| Edge | `com.microsoft.Edge.plist` | `/Library/Managed Preferences` |
| Brave | `com.brave.Browser.plist` | `/Library/Managed Preferences` |
| Firefox | `org.mozilla.firefox.plist` | both that and `/Library/Preferences` |
| A Firefox fork | `<its bundle identifier>.plist` | both |

**Chromium needs the managed directory.** `ExtensionInstallForcelist` only works
as a *mandatory* policy, and on a Mac mandatory means a forced preference - a
value in `/Library/Managed Preferences`. The same key written with `defaults
write` into `/Library/Preferences` is read as a recommendation, and a recommended
forcelist is ignored.

**The Firefox family is written twice.** Mozilla's engine reads policies from
wherever CFPreferences finds them once `EnterprisePoliciesEnabled` is true. The
managed copy cannot be overridden from a user's own `~/Library/Preferences`; the
plain copy survives a restart. `guard verify` reports a browser as locked only
when both are right.

**Zen uses a fixed preference domain.** Other Firefox forks can supply a
domain through `application.ini` and `Info.plist` when the machine-wide bundle
and its metadata have trusted ownership and permissions. User-writable bundles
cannot choose where the daemon writes system policy.

Every one of these lists is shared with whatever an administrator or a real MDM
profile put in it, so the guard merges: it sets and removes its own keys and its
own forcelist entries and leaves the rest where it was.

## The catch, and what holds anyway

`/Library/Managed Preferences` is where an MDM profile's settings land. On a Mac
that is **not enrolled in MDM, macOS clears it at startup.** A file put there by
hand works until the next restart and is then gone.

This is the registry key anybody can delete, again, and the answer is the one
`docs/pc-version.md` gives: the file is the lock, and the running guard is what
stops the lock being picked.

1. **launchd daemon** - `/Library/LaunchDaemons/ExtensionGuard.plist`, running as
   root, `RunAtLoad` so it is up at boot and `KeepAlive` so launchd restarts it
   if it is killed. It applies the policy the moment it starts.
2. **Watcher** - checks the policy files every two seconds and re-applies when
   one changes or disappears (`internal/watcher/watcher_darwin.go`).
3. **Backstop** - a full re-apply every thirty seconds regardless.
4. **Password gate** - the same one, with the hash in a root-only file.

A write that changes a file is followed by a restart of `cfprefsd`, the
preferences daemon, because it caches every list and does not watch the files
under it. That happens only when something actually changed.

## What is not there yet

Said here rather than discovered later:

- **Safari.** It is on every Mac, it cannot be removed, and none of this reaches
  it - the extensions are Chromium and Firefox extensions, and Safari takes
  policy only from MDM or Screen Time. On Windows the guard can block a browser
  it cannot reach; on macOS it cannot yet, and `guard browsers` says "not
  checked" rather than reporting a clean machine. **Until that exists, a locked
  extension on a Mac can be sidestepped by opening Safari.** Screen Time's app
  limits are the stopgap.
- **Unreachable-browser blocking** generally, for the same reason: the Windows
  mechanism (Image File Execution Options) has no counterpart here.
- **A window after a restart.** Between macOS clearing the managed directory and
  the daemon rewriting it there is a gap of seconds at boot. A Chromium browser
  launched inside it starts without the policy and picks it up when the policy
  refreshes.
- **`launchctl unload` by an administrator sticks until the next restart.** On
  Windows the watchdog brings a stopped service back; under launchd the watchdog
  is the daemon's child and is taken down with it. `KeepAlive` covers the daemon
  being killed, not it being unloaded.
- **The status window cannot show a pause or check a password itself.** The state
  file is root-only and the window is not root, so it hands the password to the
  guard to check after the administrator prompt.
- **Updates.** No release carries a macOS build, so `guard update` refuses rather
  than fetch a file of the same name built for Linux.
- **Signing and notarization.** Local builds have an ad hoc signature. A public
  release needs Developer ID signing and notarization.
- **MDM-enrolled Macs.** The MDM client owns the managed directory there and
  rewrites it on its own schedule; the guard and it would take turns. Use the MDM
  to deploy the extensions on such a machine.

## Building and installing

```sh
xcode-select --install
go install github.com/wailsapp/wails/v2/cmd/wails@v2.13.0
bash build-macos.sh                 # guard + status window into release-macos/
sudo installer/macos/install.sh     # asks for the uninstall password
sudo installer/macos/uninstall.sh   # asks for it again
```

Files it puts on the machine:

| | |
|---|---|
| `/Library/Application Support/ExtensionGuard/` | `guard`, `extension-ids.json`, `state.json` (root-only) |
| `/Applications/Extension Guard.app` | the status window |
| `/Library/LaunchDaemons/ExtensionGuard.plist` | the daemon |
| `/var/log/extension-guard/` | the activity log |
| the preference lists in the table above | the policy itself |

## Testing without installing anything

```sh
bash scripts/test-macos.sh
```

Run the script as your normal user. It runs Go vet, race-enabled tests,
statement coverage, and a CLI smoke check. The tests use temporary directories
and replace daemon control, policy cache refresh, and administrator prompts
with test stand-ins. The script prints its results without creating a repository
log. The script requires at least 80% statement coverage across the policy
writer, parser, watcher, privilege handoff, private state and trusted config,
and service lifecycle and reconciliation. The native build targets macOS 13
and later.

### Security and verification

The macOS app elevates only the installed guard and its protected configuration.
The uninstall password is transferred through a private named pipe and never
stored in process arguments by the app. The daemon and CLI serialize state
updates across processes and replace the private state file atomically. A user
with root access can modify the guard, its policies, and its saved state.

| Decision or behavior | Regression coverage | Additional evidence to collect |
|---|---|---|
| Firefox add-on status requires the policy engine, install mode, URL, and private-window setting | Each condition is made false independently. A separate test gives each plist a different add-on. | Verify actual policy enforcement and restart behavior in Firefox and Zen. |
| Privileged reads require a protected installation or bundle path | Tests cover writable files, symlinked files and directories, and user-owned application directories. | Exercise extended ACLs, a native authorization prompt, and cancellation in a disposable Mac. |
| Saved state must stay private and intact | Race-enabled tests exercise concurrent setters across goroutines and processes, invalid JSON, and unsafe permissions. | Exercise disk-full and power-loss recovery. |
| Service setup and policy enforcement must survive startup and upgrades | Tests cover launchd command handling, registration and teardown failures, a failed pause write, and restoring enforcement on expiry. | Exercise native launchd, reinstall rollback, timed pause and resume, reboot, and uninstall on a clean Mac. |

Go’s coverage report measures executed statements. The independent condition
tests above are evidence for specific decisions. A full MC/DC assessment would
need to inventory each compound decision and record test pairs that show each
condition independently changes its outcome.

## Checking a real install

After `install.sh`, with the browsers restarted:

- `chrome://policy` (and `edge://policy`, `brave://policy`) should list
  `ExtensionInstallForcelist` at level **Mandatory**. If it reads
  **Recommended**, the value is being found outside the managed directory.
- `about:policies` in Firefox should list `ExtensionSettings` as active.
- The extension's Remove button should be gone.
- Restart the Mac and look again within the first minute.
