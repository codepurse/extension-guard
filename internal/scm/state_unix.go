//go:build linux || darwin

package scm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// The guard's persistent state on the platforms that have no registry: the
// "disabled" teardown sentinel, the pause, the uninstall password hash and the
// trusted config, in one root-owned JSON file. Where that file lives is the
// platform's own decision (stateDir); what is in it is the same everywhere.

const stateFile = "state.json"

type state struct {
	GuardDisabled bool `json:"guardDisabled"`
	GuardUpdating bool `json:"guardUpdating"`
	// GuardPausedUntil is the raw pause value; see pause.go for what it means.
	GuardPausedUntil string `json:"guardPausedUntil,omitempty"`
	PasswordHash     string `json:"passwordHash"`
	TrustedConfig    string `json:"trustedConfig,omitempty"`
}

// statePath locates the private JSON store.
func statePath() string { return filepath.Join(stateDir, stateFile) }

// openPrivate opens a regular store file owned by this account. No-follow and
// nonblocking open avoid traversing symlinks or waiting on an unexpected FIFO.
func openPrivate(path string, flags int) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	var info syscall.Stat_t
	if err := syscall.Fstat(fd, &info); err != nil {
		f.Close()
		return nil, err
	}
	if info.Mode&syscall.S_IFMT != syscall.S_IFREG || info.Mode&0o077 != 0 || info.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, fmt.Errorf("%s must be a private regular file owned by the guard", path)
	}
	return f, nil
}

// readState distinguishes a first run from a damaged store. A writer must
// surface corruption instead of erasing passwords or other saved settings.
func readState() (state, error) {
	if err := checkStateDirectory(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state{}, nil
		}
		return state{}, err
	}
	f, err := openPrivate(statePath(), syscall.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return state{}, nil
	}
	if err != nil {
		return state{}, err
	}
	defer f.Close()
	var s *state
	dec := json.NewDecoder(f)
	if err := dec.Decode(&s); err != nil {
		return state{}, fmt.Errorf("read guard state: %w", err)
	}
	if s == nil || dec.Decode(new(any)) != io.EOF {
		return state{}, errors.New("guard state must be one JSON object")
	}
	return *s, nil
}

// CheckState returns any error that would make a privileged operation unsafe.
func CheckState() error {
	_, err := readState()
	return err
}

// loadState supplies the zero state to status readers without access to the
// private store. All mutations use readState and propagate its errors.
func loadState() state {
	s, _ := readState()
	return s
}

// checkStateDirectory refuses any state directory other accounts may replace.
func checkStateDirectory() error {
	info, err := os.Lstat(stateDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be a guard-owned directory with restricted permissions", stateDir)
	}
	return nil
}

// openStateLock opens a stable lock file distinct from the replaced JSON inode.
func openStateLock(name string) (*os.File, error) {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return nil, err
	}
	if err := checkStateDirectory(); err != nil {
		return nil, err
	}
	return openPrivate(filepath.Join(stateDir, name), syscall.O_CREAT|syscall.O_RDWR)
}

// updateState serializes read-modify-write across the daemon, watchdog and CLI.
// Readers see the old or new complete JSON document through the atomic rename.
func updateState(edit func(*state)) error {
	lock, err := openStateLock(".state.lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	s, err := readState()
	if err != nil {
		return err
	}
	edit(&s)

	f, err := os.CreateTemp(stateDir, ".state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	writeErr := json.NewEncoder(f).Encode(s)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if err := f.Close(); err != nil {
		writeErr = errors.Join(writeErr, err)
	}
	if writeErr != nil {
		return writeErr
	}
	return os.Rename(f.Name(), statePath())
}

// SetDisabled writes the teardown sentinel; IsDisabled reads it.
func SetDisabled(v bool) error {
	return updateState(func(s *state) { s.GuardDisabled = v })
}

// IsDisabled reports whether the disabled sentinel is set.
func IsDisabled() bool { return loadState().GuardDisabled }

// SetUpdating writes the sentinel that tells the watchdog to stand down while an
// update swaps the binaries and restarts the service. IsUpdating reads it.
func SetUpdating(v bool) error {
	return updateState(func(s *state) { s.GuardUpdating = v })
}

// IsUpdating reports whether an update is currently in progress.
func IsUpdating() bool { return loadState().GuardUpdating }

// setPauseValue and pauseValue are the raw store for the pause state; pause.go
// holds what the string means.
func setPauseValue(v string) error {
	return updateState(func(s *state) { s.GuardPausedUntil = v })
}

func pauseValue() string { return loadState().GuardPausedUntil }

// SetPasswordHash stores the bcrypt hash of the uninstall password.
func SetPasswordHash(hash string) error {
	return updateState(func(s *state) { s.PasswordHash = hash })
}

// GetPasswordHash returns the stored hash and whether one is set.
func GetPasswordHash() (string, bool) {
	if h := loadState().PasswordHash; h != "" {
		return h, true
	}
	return "", false
}

// ClearPasswordHash removes the stored hash (after a verified uninstall).
func ClearPasswordHash() error {
	return updateState(func(s *state) { s.PasswordHash = "" })
}

// SetTrustedConfig stores the config the guard considers authoritative, in the
// root-owned (0600) state file rather than the world-readable JSON next to the
// binary. See the Windows implementation for what this does and does not buy.
func SetTrustedConfig(data []byte) error {
	return updateState(func(s *state) { s.TrustedConfig = string(data) })
}

// GetTrustedConfig returns the trusted config and whether one is stored.
func GetTrustedConfig() ([]byte, bool) {
	if c := loadState().TrustedConfig; c != "" {
		return []byte(c), true
	}
	return nil, false
}

// ClearTrustedConfig removes the trusted copy (after a verified uninstall).
func ClearTrustedConfig() error {
	return updateState(func(s *state) { s.TrustedConfig = "" })
}

// ClearWrittenTargets is a no-op here. The record exists so a shared Windows
// registry list can be told apart from an administrator's own policy; on Linux
// applyChromium rewrites a managed file the guard owns outright, so a dropped id
// disappears with the rewrite and there is nothing to remember. See
// internal/policy/written_windows.go.
func ClearWrittenTargets() error { return nil }

// singletonLocks keeps watchdog locks reachable for the life of the process.
var singletonLocks = struct {
	sync.Mutex
	files []*os.File
}{}

// AcquireSingleton holds a nonblocking watchdog lock in the state directory.
// The OS releases it when the process exits.
func AcquireSingleton(name string) bool {
	safe := strings.NewReplacer(`\`, "-", "/", "-").Replace(name)
	f, err := openStateLock(".watchdog-" + safe + ".lock")
	if err != nil {
		return false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return false
	}
	singletonLocks.Lock()
	singletonLocks.files = append(singletonLocks.files, f)
	singletonLocks.Unlock()
	return true
}
