package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/codepurse/extension-guard/internal/scm"
)

// This file closes a bypass in the original design. The service reloads
// extension-ids.json from disk on every cycle, and a disabled extension is
// skipped by Targets - so anyone who could edit that file could switch
// enforcement off by adding "disabled": true, with no password and no elevation
// beyond what writing to the install directory already needs. The CLI's password
// gate on disable-extension was guarding the front door while the file sat
// unlocked next to it.
//
// The fix is to stop treating the file as authoritative. Every authorized
// mutation goes through Commit, which records the config in SYSTEM-owned state
// (registry on Windows, the root-owned state file on Linux) before writing the
// file. LoadTrusted then reconciles the two on every cycle and lets the recorded
// copy win, rewriting the file to match.
//
// What this does and does not buy: on a machine where the user is a local
// administrator, no user-space store is beyond reach - an admin can edit the
// registry as readily as the file. What changes is that tampering must now
// survive continuous correction by a SYSTEM service instead of persisting the
// moment it is saved, and it has to happen somewhere far less discoverable than
// a JSON file sitting beside the binary. That is the same bar comparable
// blockers hold, and it is the bar the timer work depends on: a "locked until
// Friday" promise is worth nothing if the deadline lives in a file the blocked
// person can open in Notepad.

// The trusted store is reached through these vars rather than called directly so
// tests can substitute an in-memory one; the real store is the registry (Windows)
// or the root-owned state file (Linux), neither of which a test should touch.
var (
	getTrusted = scm.GetTrustedConfig
	setTrusted = scm.SetTrustedConfig
)

// Trust describes how the on-disk config compared against the trusted copy.
type Trust int

const (
	// TrustAdopted means no trusted copy existed, so the on-disk config was taken
	// as the starting point and recorded. This is the expected result on a fresh
	// install and on the first run after upgrading from a build that predates the
	// trusted store.
	TrustAdopted Trust = iota
	// TrustOK means the on-disk config matched the trusted copy.
	TrustOK
	// TrustRepaired means the on-disk config had been changed behind the guard's
	// back; the trusted copy was enforced and the file rewritten to match.
	TrustRepaired
)

// String returns the trust result for logs.
func (t Trust) String() string {
	switch t {
	case TrustOK:
		return "ok"
	case TrustRepaired:
		return "repaired"
	default:
		return "adopted"
	}
}

// Canonical returns the config's canonical JSON encoding: the exact bytes
// Commit writes to disk, so a file written by Commit compares equal to its
// trusted copy byte for byte. Comparing canonical encodings rather than raw file
// bytes means reformatting or reordering whitespace is not mistaken for tamper -
// only a change in meaning counts.
func (c Config) Canonical() ([]byte, error) {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// LoadTrusted loads the config at path and reconciles it against the trusted
// copy, returning the config the guard should actually enforce.
//
// It self-heals: when the file disagrees with the trusted copy, the trusted copy
// is returned and the file is rewritten to match, mirroring how the guard
// already re-asserts the browser policy after registry tamper. A failure to
// rewrite is not fatal - enforcing the right config matters more than fixing the
// file, and the next cycle tries again.
func LoadTrusted(path string) (Config, Trust, error) {
	trusted, haveTrusted := getTrusted()
	if !haveTrusted {
		diskCfg, err := LoadConfig(path)
		if err != nil {
			return Config{}, TrustAdopted, err
		}
		canon, err := diskCfg.Canonical()
		if err != nil {
			return Config{}, TrustAdopted, err
		}
		if err := setTrusted(canon); err != nil && mustSaveTrusted() {
			return Config{}, TrustAdopted, fmt.Errorf("record trusted config: %w", err)
		}
		return diskCfg, TrustAdopted, nil
	}

	// A damaged trusted copy must not authorize adoption of a possibly edited
	// mirror. The running daemon retains its last valid configuration.
	trustedCfg, err := decodeTrustedConfig(trusted)
	if err != nil {
		return Config{}, TrustOK, err
	}
	diskCfg, diskErr := LoadConfig(path)
	if diskErr != nil {
		// Unreadable or missing file, but we know what it should contain.
		_ = writeConfigMirror(path, trusted)
		return trustedCfg, TrustRepaired, nil
	}

	canon, err := diskCfg.Canonical()
	if err != nil {
		return trustedCfg, TrustRepaired, err
	}
	if bytes.Equal(canon, trusted) {
		return diskCfg, TrustOK, nil
	}

	_ = writeConfigMirror(path, trusted)
	return trustedCfg, TrustRepaired, nil
}

// LoadEnforced returns the config the guard is enforcing, writing nothing.
//
// It answers the same question LoadTrusted does - the trusted copy wins over a
// hand-edited file - and deliberately drops the other half: the repair. That
// makes it the right call for a reader, and LoadTrusted the wrong one, for two
// reasons that only became clear after the repair fired somewhere nobody meant
// it to.
//
// The first is scope. Repairing the config is enforcement, and enforcement is
// the service's job; it already does this every thirty seconds, as SYSTEM, with
// the tamper entry in the activity log that makes it accountable. A read-only
// status window doing it as well adds no protection - the file is corrected
// either way - and spends a silent write to say so.
//
// The second is that the writer cannot always tell which file it has. Both
// defaultConfigPath implementations fall back to walking up from the working
// directory, so a process started somewhere unexpected resolves to whatever
// extension-ids.json is above it. That is how `wails build` came to revert this
// repository's config on every build: Wails generates its bindings by running
// the status window binary, NewApp resolved the repo's file, and the repair
// dutifully overwrote it with the trusted copy from the developer's own install.
// A read that cannot write cannot make that mistake.
func LoadEnforced(path string) (Config, error) {
	if data, ok := getTrusted(); ok {
		return decodeTrustedConfig(data)
	}
	return LoadConfig(path)
}

// TrustedConfig returns a usable recorded config and whether one is available.
func TrustedConfig() (Config, bool) {
	data, exists := getTrusted()
	if !exists {
		return Config{}, false
	}
	cfg, err := decodeTrustedConfig(data)
	return cfg, err == nil
}

// decodeTrustedConfig rejects damaged records and JSON null before enforcement.
func decodeTrustedConfig(data []byte) (Config, error) {
	var cfg *Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("read trusted config: %w", err)
	}
	if cfg == nil {
		return Config{}, errors.New("trusted config must be a JSON object")
	}
	return *cfg, nil
}

// mustSaveTrusted distinguishes a macOS root operation from a development
// caller that can write a local config without a service state store.
func mustSaveTrusted() bool { return runtime.GOOS == "darwin" && os.Geteuid() == 0 }

// Commit records cfg as the trusted copy and writes it to path. Every authorized
// mutation - the installer's component pick, the extension toggles, an install -
// goes through here, and nothing else should write the config file.
//
// The trusted copy is recorded first on purpose. If recording succeeds and the
// file write then fails, the next LoadTrusted repairs the file from the trusted
// copy and the change survives. In the other order, a failure to record would
// leave an authorized change on disk that the next cycle would revert as tamper.
func Commit(cfg Config, path string) error {
	canon, err := cfg.Canonical()
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if err := setTrusted(canon); err != nil {
		// Platforms with no state store (and unprivileged callers) simply have no
		// trusted copy; that is the pre-existing behaviour and the file is still
		// the config. But if a copy *is* recorded and we could not update it, the
		// write would be reverted on the next cycle - refuse rather than mislead.
		if _, haveTrusted := getTrusted(); haveTrusted || mustSaveTrusted() {
			return fmt.Errorf("record trusted config: %w", err)
		}
	}
	if err := writeConfigMirror(path, canon); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}

// writeConfigMirror updates the on-disk copy. The macOS daemon can repair a
// missing or replaced config without truncating it or following a symlink.
func writeConfigMirror(path string, data []byte) error {
	if runtime.GOOS == "darwin" {
		return writeFileAtomic(path, data)
	}
	return os.WriteFile(path, data, 0o644)
}

// writeFileAtomic stages a readable file beside its destination. A single
// rename publishes the complete config or preference file.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".extension-guard-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	if writeErr == nil {
		writeErr = tmp.Chmod(0o644)
	}
	if writeErr == nil {
		writeErr = tmp.Sync()
	}
	if err := tmp.Close(); err != nil {
		writeErr = errors.Join(writeErr, err)
	}
	if writeErr != nil {
		return writeErr
	}
	return os.Rename(tmp.Name(), path)
}
