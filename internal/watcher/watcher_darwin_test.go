//go:build darwin

package watcher

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// watchTemp returns a watcher with an isolated policy path and a ready signal
// that closes after the initial snapshot has completed.
func watchTemp(t *testing.T) (string, *Watcher, <-chan struct{}) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "com.example.browser.plist")
	ready := make(chan struct{})
	snapshots := 0
	w := newWatcher(func() []string {
		snapshots++
		if snapshots == 2 {
			close(ready)
		}
		return []string{path}
	}, 20*time.Millisecond)
	return path, w, ready
}

// waitUntilPolling synchronizes the first edit with the watcher baseline.
func waitUntilPolling(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher never took its initial snapshot")
	}
}

// waitFor checks a condition until it succeeds or the test times out.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The three things that can happen to a policy file - it appears, it is edited,
// it is deleted - each have to be reported, and the last is the one macOS itself
// does on a machine with no MDM.
func TestEveryKindOfChangeIsReported(t *testing.T) {
	path, w, ready := watchTemp(t)
	var changes atomic.Int32
	done := make(chan error, 1)
	go func() { done <- w.Run(func() { changes.Add(1) }) }()
	defer w.Stop()

	waitUntilPolling(t, ready)
	if n := changes.Load(); n != 0 {
		t.Fatalf("%d changes reported with nothing happening", n)
	}

	if err := os.WriteFile(path, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the file appearing", func() bool { return changes.Load() == 1 })

	if err := os.WriteFile(path, []byte("one and more"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the file being edited", func() bool { return changes.Load() == 2 })

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the file being deleted", func() bool { return changes.Load() == 3 })

	w.Stop()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after Stop")
	}
}

// The callback is the service putting the policy back, which writes the very
// file being watched. If that write counted as the next change the watcher would
// call back for ever - so one outside change must produce exactly one callback.
func TestTheGuardsOwnCorrectionIsNotAChange(t *testing.T) {
	path, w, ready := watchTemp(t)
	var changes atomic.Int32
	go func() {
		_ = w.Run(func() {
			changes.Add(1)
			_ = os.WriteFile(path, []byte("put back by the guard"), 0o644)
		})
	}()
	defer w.Stop()

	waitUntilPolling(t, ready)
	if err := os.WriteFile(path, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the tamper being noticed", func() bool { return changes.Load() >= 1 })
	time.Sleep(300 * time.Millisecond) // fifteen polls
	if n := changes.Load(); n != 1 {
		t.Errorf("one change produced %d callbacks", n)
	}
}

func TestStopIsSafeToCallTwice(t *testing.T) {
	_, w, _ := watchTemp(t)
	w.Stop()
	w.Stop()
	if err := w.Run(func() {}); err != nil {
		t.Errorf("Run on a stopped watcher returned %v", err)
	}
}

// TestSnapshotNoticesAChangedPathSet covers absent files with equal stamps.
func TestSnapshotNoticesAChangedPathSet(t *testing.T) {
	a := map[string]stamp{"old.plist": {}}
	b := map[string]stamp{"new.plist": {}}
	if sameSnapshot(a, b) {
		t.Fatal("different watched files were reported as unchanged")
	}
}
