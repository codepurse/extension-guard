//go:build darwin

package watcher

import (
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/codepurse/extension-guard/internal/policy"
)

// The macOS watcher. Windows is told when a registry key changes; there is no
// equally small thing to be told by here, so this asks - it looks at the files
// the policy lives in every couple of seconds and reports when one of them is
// not what it was.
//
// Polling is the honest size for the job. There are a handful of files, a stat
// of each costs nothing, and the event it is waiting for is the one this
// platform is known for: macOS clears /Library/Managed Preferences on a machine
// with no MDM, and thirty seconds of backstop is a long time for every Chromium
// browser to be running unlocked.
const pollInterval = 2 * time.Second

// Watcher polls the policy files until stopped.
type Watcher struct {
	stop     chan struct{}
	once     sync.Once
	files    func() []string
	interval time.Duration
}

// New returns a watcher for the installed browser policy files.
func New() (*Watcher, error) {
	return newWatcher(policy.WatchedFiles, pollInterval), nil
}

// newWatcher configures polling for one independent watcher.
func newWatcher(files func() []string, interval time.Duration) *Watcher {
	return &Watcher{stop: make(chan struct{}), files: files, interval: interval}
}

// Stop ends Run. Safe to call more than once.
func (w *Watcher) Stop() { w.once.Do(func() { close(w.stop) }) }

// stamp is what a file looked like: enough to notice it being replaced, edited
// or removed, without reading it.
type stamp struct {
	exists bool
	size   int64
	mod    time.Time
	inode  uint64
	change time.Time
}

// snapshot records identity and change time so replacements cannot look unchanged.
func (w *Watcher) snapshot() map[string]stamp {
	out := map[string]stamp{}
	for _, path := range w.files() {
		var s stamp
		if info, err := os.Lstat(path); err == nil {
			s = stamp{exists: true, size: info.Size(), mod: info.ModTime()}
			if stat, ok := info.Sys().(*syscall.Stat_t); ok {
				s.inode = stat.Ino
				s.change = time.Unix(stat.Ctimespec.Sec, stat.Ctimespec.Nsec)
			}
		}
		out[path] = s
	}
	return out
}

// sameSnapshot checks that every watched path has the same file stamp.
func sameSnapshot(a, b map[string]stamp) bool {
	if len(a) != len(b) {
		return false
	}
	for path, s := range a {
		if other, ok := b[path]; !ok || other != s {
			return false
		}
	}
	return true
}

// Run calls onChange whenever a policy file changes, until Stop.
//
// The snapshot is taken again *after* onChange returns, not before. onChange is
// the service re-applying the policy, which rewrites these same files; measuring
// from before it would see the guard's own correction as the next change and
// call back for ever. The service’s periodic reconciliation covers changes
// that land during this callback and are already present in the new snapshot.
func (w *Watcher) Run(onChange func()) error {
	last := w.snapshot()
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stop:
			return nil
		case <-ticker.C:
			if sameSnapshot(last, w.snapshot()) {
				continue
			}
			onChange()
			last = w.snapshot()
		}
	}
}
