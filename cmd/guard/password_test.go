package main

import (
	"strings"
	"testing"

	"github.com/codepurse/extension-guard/internal/auth"
)

// TestReadPasswordInput covers both size boundaries and preserves raw bytes.
func TestReadPasswordInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		ok   bool
	}{
		{"empty", "", false},
		{"one byte", "x", true},
		{"raw whitespace", " a\nb ", true},
		{"maximum", strings.Repeat("x", auth.MaxLength), true},
		{"too long", strings.Repeat("x", auth.MaxLength+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readPasswordInput(strings.NewReader(tc.in))
			if (err == nil) != tc.ok || (tc.ok && got != tc.in) {
				t.Errorf("unexpected password read outcome: %v", err)
			}
		})
	}
}

// TestMacAdministratorCommands checks that reads and mutations are distinct.
func TestMacAdministratorCommands(t *testing.T) {
	for _, cmd := range []string{"select", "remove", "stop", "run", "disable", "enable", "install-service", "uninstall-service"} {
		if !needsMacAdmin(cmd) {
			t.Errorf("%s can change system state without the macOS privilege check", cmd)
		}
	}
	for _, cmd := range []string{"version", "status", "verify", "detect", "browsers", "hardening", "activity"} {
		if needsMacAdmin(cmd) {
			t.Errorf("%s unexpectedly requires administrator privileges", cmd)
		}
	}
}
