//go:build linux || darwin

package scm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The state file is where the uninstall password hash and the trusted config
// live, in a root-owned directory. TestMain points it at a temporary one before
// anything runs, so no test here can read or replace the real thing - which, on
// a machine with the guard installed, would be changing its password.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "extension-guard-scm-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot make a temporary directory:", err)
		os.Exit(1)
	}
	stateDir = dir
	isolate()
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func freshState(t *testing.T) {
	t.Helper()
	old := stateDir
	stateDir = t.TempDir()
	t.Cleanup(func() { stateDir = old })
	if strings.HasPrefix(stateDir, "/etc") || strings.HasPrefix(stateDir, "/Library") {
		t.Fatalf("refusing to run: %s is a real state directory", stateDir)
	}
}

func TestStateSurvivesBeingWrittenAndReadBack(t *testing.T) {
	freshState(t)
	if IsDisabled() || IsUpdating() || IsPaused() {
		t.Fatal("a machine with no state file reads as disabled, updating or paused")
	}
	if _, ok := GetPasswordHash(); ok {
		t.Fatal("a machine with no state file has a password")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(SetPasswordHash("hash"))
	must(SetDisabled(true))
	must(SetTrustedConfig([]byte(`{"extensions":[]}`)))
	must(Pause(time.Time{}))

	// Each setter rewrites the whole file, so the thing to pin is that none of
	// them drops what another one wrote.
	if h, ok := GetPasswordHash(); !ok || h != "hash" {
		t.Errorf("password hash: %q %v", h, ok)
	}
	if !IsDisabled() {
		t.Error("the teardown sentinel was lost")
	}
	if c, ok := GetTrustedConfig(); !ok || string(c) != `{"extensions":[]}` {
		t.Errorf("trusted config: %q %v", c, ok)
	}
	if !IsPaused() {
		t.Error("the pause was lost")
	}

	must(Resume())
	must(ClearPasswordHash())
	must(ClearTrustedConfig())
	if IsPaused() {
		t.Error("still paused after resume")
	}
	if _, ok := GetPasswordHash(); ok {
		t.Error("the password hash outlived being cleared")
	}
	if !IsDisabled() {
		t.Error("clearing the password cleared the sentinel with it")
	}
}

// The file holds a password hash. It must not be readable by the person the
// password is there to slow down.
func TestStateFileIsPrivate(t *testing.T) {
	freshState(t)
	if err := SetPasswordHash("hash"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(statePath())
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("state file is %v, want 0600", perm)
	}
}

func TestOnlyOneWatchdogAtATime(t *testing.T) {
	freshState(t)
	name := fmt.Sprintf("test-%d-%d", os.Getpid(), time.Now().UnixNano())
	if !AcquireSingleton(name) {
		t.Fatal("could not take a lock nobody holds")
	}
	runtime.GC()
	if AcquireSingleton(name) {
		t.Error("the same lock was taken twice")
	}
}

// TestConcurrentStateUpdates verifies that independent setters retain all updates.
func TestConcurrentStateUpdates(t *testing.T) {
	freshState(t)
	var wg sync.WaitGroup
	for _, update := range []func() error{
		func() error { return SetPasswordHash("secret hash") },
		func() error { return SetTrustedConfig([]byte("saved config")) },
		func() error { return SetDisabled(true) },
		func() error { return SetUpdating(true) },
		func() error { return Pause(time.Time{}) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := update(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	s, err := readState()
	if err != nil {
		t.Fatal(err)
	}
	if s.PasswordHash != "secret hash" || s.TrustedConfig != "saved config" ||
		!s.GuardDisabled || !s.GuardUpdating || !IsPaused() {
		t.Errorf("state lost a concurrent update: %+v", s)
	}
}

// TestStateRejectsUnsafeFiles checks that setters preserve questionable state.
func TestStateRejectsUnsafeFiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
		mode os.FileMode
	}{
		{"truncated JSON", "{", 0o600},
		{"null", "null", 0o600},
		{"trailing document", "{} {}", 0o600},
		{"public file", "{}", 0o644},
		{"nonregular file", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			freshState(t)
			if tc.mode == 0 {
				if err := os.Mkdir(statePath(), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(statePath(), []byte(tc.data), tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := SetDisabled(true); err == nil {
				t.Fatal("unsafe state was overwritten")
			}
		})
	}
}

// TestStateRejectsWritableDirectory verifies lock creation respects the state boundary.
func TestStateRejectsWritableDirectory(t *testing.T) {
	freshState(t)
	if err := os.Chmod(stateDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := SetPasswordHash("hash"); err == nil {
		t.Fatal("wrote private state in a directory writable by other users")
	}
}

// TestStateAcrossProcesses verifies both writers participate in the file lock.
func TestStateAcrossProcesses(t *testing.T) {
	freshState(t)
	type result struct {
		output []byte
		err    error
	}
	results := make(chan result, 2)
	for _, field := range []string{"password", "pause"} {
		go func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestStateChildProcess$")
			cmd.Env = append(os.Environ(), "EXTENSION_GUARD_TEST_STATE="+stateDir, "EXTENSION_GUARD_TEST_FIELD="+field)
			out, err := cmd.CombinedOutput()
			results <- result{out, err}
		}()
	}
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Errorf("state writer failed: %v, %s", r.err, r.output)
		}
	}
	if hash, ok := GetPasswordHash(); !ok || hash != "final hash" || !Paused().Until.After(time.Now()) {
		t.Fatal("one process lost the other process’s state")
	}
	if err := CheckState(); err != nil {
		t.Fatal(err)
	}
}

// TestStateChildProcess is a subprocess fixture for the concurrent writer test.
func TestStateChildProcess(t *testing.T) {
	dir := os.Getenv("EXTENSION_GUARD_TEST_STATE")
	if dir == "" {
		t.Skip("subprocess fixture")
	}
	relative, err := filepath.Rel(os.TempDir(), dir)
	if err != nil || !strings.HasPrefix(relative, "TestStateAcrossProcesses") {
		t.Fatal("subprocess fixture requires its parent’s temporary directory")
	}
	releaseStateDir := stateDir
	stateDir = dir
	t.Cleanup(func() { stateDir = releaseStateDir })
	for range 15 {
		var err error
		switch os.Getenv("EXTENSION_GUARD_TEST_FIELD") {
		case "password":
			err = SetPasswordHash("final hash")
		case "pause":
			err = Pause(time.Now().Add(time.Hour))
		default:
			t.Fatal("unknown test state field")
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}
