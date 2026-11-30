//go:build darwin

// Package scm's macOS implementation replaces the Windows Service Control
// Manager with launchd (via launchctl). The persistent state is the same
// root-owned JSON file Linux uses - see state_unix.go - kept where macOS expects
// a daemon's support files rather than under /etc.
package scm

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// stateDir holds the guard's persistent state - see state_unix.go. It is also
// where the installer puts the binary and the config, so one directory a
// standard user cannot write holds everything the guard trusts.
var stateDir = "/Library/Application Support/ExtensionGuard"

// daemonDir is where a system-wide launchd job is declared, and it is where
// kardianos/service writes the one it installs: <name>.plist, with the name as
// its label.
const daemonDir = "/Library/LaunchDaemons"

// launchctl is a var so a test can stand in for it: the real one talks to
// launchd, which is not something a test may start or stop a daemon through.
var launchctl = func(args ...string) ([]byte, error) {
	return exec.Command("/bin/launchctl", args...).CombinedOutput()
}

// daemonPath locates a system launchd service declaration.
func daemonPath(name string) string { return filepath.Join(daemonDir, name+".plist") }

// target is the service as launchctl's newer verbs name it: the system domain,
// then the label.
func target(name string) string { return "system/" + name }

// Harden makes sure the job is not marked disabled, which is what `launchctl
// disable` leaves behind and what would keep it from loading at boot. Restarting
// it when it dies is KeepAlive in the job itself, set at install time by the
// guardsvc service options. Safe to call repeatedly.
func Harden(name string) error {
	_, err := launchctl("enable", target(name))
	return err
}

// EnsureRunning loads the job if launchd has forgotten it and starts it if it is
// not running. It returns "restarted" if it had to do either, otherwise "ok".
//
// Two steps because launchd has two ways of not running something. `stop` (an
// unload) removes the job from launchd altogether, and a kickstart of a job that
// is not loaded fails; so the declaration on disk is bootstrapped first and the
// kickstart follows whatever that said - bootstrapping a job that is already
// loaded is an error, and not one worth telling apart from the others.
func EnsureRunning(name string) (string, error) {
	_, _ = launchctl("enable", target(name))
	if IsRunning(name) {
		return "ok", nil
	}
	_, _ = launchctl("bootstrap", "system", daemonPath(name))
	if _, err := launchctl("kickstart", target(name)); err != nil {
		return "", err
	}
	return "restarted", nil
}

// IsRunning reports whether launchd has the job running. It works for an
// unprivileged caller, so the status window can use it.
func IsRunning(name string) bool {
	out, err := launchctl("print", target(name))
	if err != nil {
		return false
	}
	return jobRunning(string(out))
}

// jobRunning reads the state out of `launchctl print`. The output is documented
// as not being an interface, so this looks for the one line it needs - "state =
// running" - and treats anything else, including a format it does not
// recognize, as not running. That errs towards the watchdog starting a job that
// was already up, which launchd shrugs at.
func jobRunning(printed string) bool {
	for _, line := range strings.Split(printed, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(key) == "state" {
			return strings.TrimSpace(val) == "running"
		}
	}
	return false
}

// Exists reports whether the launchd job is declared on disk.
func Exists(name string) bool {
	_, err := os.Stat(daemonPath(name))
	return err == nil
}
