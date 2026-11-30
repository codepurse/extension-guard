package policy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// isolatedTrust replaces the machine’s config store with one per test.
func isolatedTrust(t *testing.T) (*[]byte, *error) {
	t.Helper()
	oldGet, oldSet := getTrusted, setTrusted
	t.Cleanup(func() { getTrusted, setTrusted = oldGet, oldSet })
	var stored []byte
	var saveErr error
	getTrusted = func() ([]byte, bool) { return stored, stored != nil }
	setTrusted = func(data []byte) error {
		if saveErr != nil {
			return saveErr
		}
		stored = bytes.Clone(data)
		return nil
	}
	return &stored, &saveErr
}

// TestTrustedConfigAdoptsThenRepairs exercises fresh install and disk drift.
func TestTrustedConfigAdoptsThenRepairs(t *testing.T) {
	store, _ := isolatedTrust(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if _, _, err := LoadTrusted(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing initial config: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{ "extensions": [{ "name": "lock" }] }`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, result, err := LoadTrusted(path)
	if err != nil || result != TrustAdopted || len(cfg.Extensions) != 1 || *store == nil {
		t.Fatalf("initial adoption failed: %v, %v", result, err)
	}
	if _, result, err := LoadTrusted(path); err != nil || result != TrustOK {
		t.Fatalf("formatting alone changed trust: %v, %v", result, err)
	}
	if cfg, ok := TrustedConfig(); !ok || !cfg.AnyEnabled() {
		t.Fatal("trusted copy is missing or inactive")
	}
	edited := []byte(`{"extensions":[{"name":"lock","disabled":true}]}`)
	if err := os.WriteFile(path, edited, 0o644); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadEnforced(path); err != nil || !cfg.AnyEnabled() {
		t.Fatalf("read-only load accepted the edit: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, edited) {
		t.Fatalf("read-only load changed the mirror: %v", err)
	}
	for _, scenario := range []string{"modified", "missing", "malformed"} {
		t.Run(scenario, func(t *testing.T) {
			switch scenario {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				if err := os.WriteFile(path, []byte("{"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cfg, result, err := LoadTrusted(path)
			if err != nil || result != TrustRepaired || !cfg.AnyEnabled() {
				t.Fatalf("repair failed: %v, %v", result, err)
			}
			if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, *store) {
				t.Fatalf("mirror was not repaired: %v", err)
			}
		})
	}
}

// TestCorruptTrustedConfigCannotAuthorizeMirrorAdoption covers a damaged record.
func TestCorruptTrustedConfigCannotAuthorizeMirrorAdoption(t *testing.T) {
	store, _ := isolatedTrust(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"extensions":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, damaged := range []string{"{", "null"} {
		*store = []byte(damaged)
		if _, _, err := LoadTrusted(path); err == nil {
			t.Fatal("service accepted a corrupt trusted store")
		}
		if _, err := LoadEnforced(path); err == nil {
			t.Fatal("reader accepted a corrupt trusted store")
		}
		if _, ok := TrustedConfig(); ok || string(*store) != damaged {
			t.Fatal("corrupt trusted store was treated as a new installation")
		}
	}
}

// TestCommitPreservesTrustedIntentWhenTheMirrorFails checks recovery order.
func TestCommitPreservesTrustedIntentWhenTheMirrorFails(t *testing.T) {
	store, saveErr := isolatedTrust(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := Config{Extensions: []Extension{{Name: "lock"}}}
	if err := Commit(cfg, path); err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(*store)
	cfg.Extensions[0].Disabled = true
	*saveErr = errors.New("store unavailable")
	if err := Commit(cfg, path); !errors.Is(err, *saveErr) {
		t.Fatalf("trusted write failure was lost: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("failed trusted write changed the mirror: %v", err)
	}
	*saveErr = nil
	unwritable := filepath.Join(dir, "missing", "config.json")
	if err := Commit(cfg, unwritable); err == nil || bytes.Equal(*store, original) {
		t.Fatal("failed mirror write lost the authorized trusted change")
	}
	got, result, err := LoadTrusted(path)
	if err != nil || result != TrustRepaired || got.AnyEnabled() {
		t.Fatalf("authorized change was not recovered: %v, %v", result, err)
	}
}
