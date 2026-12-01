//go:build darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// guardBinary is the guard's file name here.
const guardBinary = "guard"

const macInstallDir = "/Library/Application Support/ExtensionGuard"

// installDirs is where else to look for the guard and its config.
//
// On a Mac the window is an application bundle, and its executable is three
// directories inside it - there is no "beside" for the guard to be in without
// writing into the bundle, which is the one thing that would break its
// signature. So the installer keeps the guard and the config in the directory
// the service's state already lives in (see internal/scm), and this is that
// directory.
func installDirs() []string {
	return []string{macInstallDir}
}

// guardPath resolves only the installed guard before asking for elevation.
func (a *App) guardPath() (string, error) {
	return installedGuardPath(macInstallDir, 0)
}

// installedGuardPath checks the installation directory and both files the
// elevated command trusts. Group and world writes or symlinks are refused.
func installedGuardPath(dir string, owner uint32) (string, error) {
	for _, path := range []string{dir, filepath.Join(dir, guardBinary), filepath.Join(dir, "extension-ids.json")} {
		info, err := os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("the installed guard is unavailable: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != owner || info.Mode().Perm()&0o022 != 0 {
			return "", fmt.Errorf("unsafe ownership or permissions at %s", path)
		}
		if (path == dir && !info.IsDir()) || (path != dir && !info.Mode().IsRegular()) {
			return "", fmt.Errorf("unexpected file type at %s", path)
		}
		if filepath.Base(path) == guardBinary && info.Mode().Perm()&0o100 == 0 {
			return "", fmt.Errorf("the installed guard is not executable")
		}
	}
	return filepath.Join(dir, guardBinary), nil
}
