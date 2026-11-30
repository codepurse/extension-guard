//go:build !darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// guardPath locates the guard beside the window or in its installation directory.
func (a *App) guardPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", errors.New("could not locate this program")
	}
	dirs := append([]string{filepath.Dir(exe)}, installDirs()...)
	for _, dir := range dirs {
		if p := filepath.Join(dir, guardBinary); fileExists(p) {
			return p, nil
		}
	}
	return "", errors.New(guardBinary + " is not beside this window")
}
