//go:build darwin

package main

import (
	"os/exec"
	"strings"
)

// systemPrefersLight asks macOS which appearance is in use. The answer is a
// preference that exists only in dark mode - AppleInterfaceStyle reads "Dark",
// and in light mode the key is absent and `defaults` fails - so anything other
// than that one word is light, which is also this window's default.
func systemPrefersLight() bool {
	out, err := exec.Command("/usr/bin/defaults", "read", "-g", "AppleInterfaceStyle").Output()
	if err != nil {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(string(out)), "Dark")
}
