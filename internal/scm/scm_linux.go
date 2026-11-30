//go:build linux

// Package scm's Linux implementation replaces the Windows Service Control
// Manager + registry with systemd (via systemctl) and a root-owned JSON state
// file. The state file is shared with macOS and lives in state_unix.go; this
// file is the systemd half.
package scm

import (
	"os"
	"os/exec"
	"path/filepath"
)

// stateDir holds the guard's persistent state - see state_unix.go.
var stateDir = "/etc/extension-guard"

const unitDir = "/etc/systemd/system"

func unitPath(name string) string { return filepath.Join(unitDir, name+".service") }

// Harden ensures the service starts at boot. Auto-restart on failure is set in
// the unit at install time (Restart=always, via the guardsvc service options);
// enabling here covers boot start. Safe to call repeatedly.
func Harden(name string) error {
	return exec.Command("systemctl", "enable", name+".service").Run()
}

// EnsureRunning enables the service and starts it if it is not already active.
// It returns "restarted" if it had to start it, otherwise "ok".
func EnsureRunning(name string) (string, error) {
	_ = exec.Command("systemctl", "enable", name+".service").Run()
	if IsRunning(name) {
		return "ok", nil
	}
	if err := exec.Command("systemctl", "start", name+".service").Run(); err != nil {
		return "", err
	}
	return "restarted", nil
}

// IsRunning reports whether the systemd unit is currently active. It works for
// an unprivileged caller, so the status UI can use it.
func IsRunning(name string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", name+".service").Run() == nil
}

// Exists reports whether the systemd unit file is installed.
func Exists(name string) bool {
	_, err := os.Stat(unitPath(name))
	return err == nil
}
