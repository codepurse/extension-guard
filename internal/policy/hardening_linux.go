//go:build linux

package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The Linux half of hardening.go. Same settings, same knobSupport table, written
// as managed policy JSON instead of registry DWORDs.
//
// hardeningPolicyFileName is a third file, separate from the extension and domain
// ones, for the reason stated in urlblock_linux.go: Chromium merges every JSON
// file in the managed directory and each enforcer rewrites its own file
// wholesale, so sharing one would mean whichever ran second erased the other's
// policy.
const hardeningPolicyFileName = "extension-guard-hardening.json"

// ApplyHardening reconciles every browser's hardening policy with cfg. Requires
// root.
func ApplyHardening(cfg Config) error {
	h := cfg.Hardened()
	var errs []string
	for _, k := range ChromiumKinds {
		if err := applyChromiumHardening(cfg, k, h); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", k, err))
		}
	}
	if err := applyFirefoxHardening(h); err != nil {
		errs = append(errs, fmt.Sprintf("firefox: %v", err))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// applyChromiumHardening writes the wanted document wholesale, which reconciles by
// construction. Nothing wanted clears a file we previously wrote - a knob turned
// off has to stop being enforced - but does not create one where none existed.
func applyChromiumHardening(cfg Config, k Kind, h Hardening) error {
	dir := chromiumManagedDir[k]
	path := filepath.Join(dir, hardeningPolicyFileName)
	doc := chromiumHardeningDoc(cfg, k, h)
	if len(doc) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// applyFirefoxHardening merges into the shared policies.json, touching only the
// keys it owns, so the extension enforcer's ExtensionSettings and the domain
// enforcer's WebsiteFilter survive a cycle in which all three run.
//
// Firefox is absent from knobSupport for safe-search, so what this writes is
// private browsing and the DNS filter.
func applyFirefoxHardening(h Hardening) error {
	path := firefoxPoliciesPath()
	want := firefoxHardeningDoc(h)
	if len(want) == 0 {
		// Nothing wanted and no document to clean up: leave the machine alone
		// rather than creating a policies.json to hold nothing.
		if _, err := os.Stat(path); err != nil {
			return nil
		}
	}
	if err := os.MkdirAll(firefoxPoliciesDir, 0o755); err != nil {
		return err
	}
	doc := readFirefoxDoc()
	policies := childMap(doc, "policies")
	// Every owned key is set or deleted on every pass, which reconciles by
	// construction: a knob turned off has its key removed on the next cycle
	// without anything having to remember that it used to be on.
	for _, key := range []string{firefoxPrivateKey, firefoxDoHKey} {
		if val, ok := want[key]; ok {
			policies[key] = val
		} else {
			delete(policies, key)
		}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// VerifyHardening reports, per browser, whether every setting the hardening asks
// for is present and correct.
func VerifyHardening(cfg Config) []Status {
	h := cfg.Hardened()
	installed := DetectBrowsers()
	out := make([]Status, 0, len(ChromiumKinds)+1)
	for _, k := range ChromiumKinds {
		out = append(out, verifyChromiumHardening(cfg, k, h, installed[k]))
	}
	out = append(out, verifyFirefoxHardening(h, installed[Firefox]))
	return out
}

func verifyChromiumHardening(cfg Config, k Kind, h Hardening, installed bool) Status {
	s := Status{Kind: k, Installed: installed}
	want := chromiumHardeningDoc(cfg, k, h)
	if len(want) == 0 {
		return notAvailableOr(s, h.Any())
	}
	present := map[string]any{}
	if data, err := os.ReadFile(filepath.Join(chromiumManagedDir[k], hardeningPolicyFileName)); err == nil {
		_ = json.Unmarshal(data, &present)
	}
	matched := 0
	for name, val := range want {
		// Compared through JSON rather than by ==: a number that went through
		// encoding/json comes back as float64, so 1 and 1.0 are the same setting and
		// a direct comparison against the int literal above would never match.
		if sameJSON(present[name], val) {
			matched++
		}
	}
	return lockStatus(s, matched, len(want))
}

func verifyFirefoxHardening(h Hardening, installed bool) Status {
	s := Status{Kind: Firefox, Installed: installed}
	want := firefoxHardeningDoc(h)
	if len(want) == 0 {
		return notAvailableOr(s, h.Any())
	}
	var doc struct {
		Policies map[string]any `json:"policies"`
	}
	if data, err := os.ReadFile(firefoxPoliciesPath()); err == nil {
		_ = json.Unmarshal(data, &doc)
	}
	matched := 0
	for key, val := range want {
		// Through JSON for the reason verifyChromiumHardening does it: the DoH
		// policy is an object, and comparing a decoded map[string]any against the
		// one built above by == is not something Go will even allow.
		if sameJSON(doc.Policies[key], val) {
			matched++
		}
	}
	return lockStatus(s, matched, len(want))
}

// RemoveHardening clears every setting the guard manages here, whatever the config
// currently asks for. Used on an authorized teardown and at the start of a pause.
func RemoveHardening(cfg Config) error {
	var errs []string
	for _, k := range ChromiumKinds {
		if err := applyChromiumHardening(cfg, k, Hardening{}); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", k, err))
		}
	}
	if err := applyFirefoxHardening(Hardening{}); err != nil {
		errs = append(errs, fmt.Sprintf("firefox: %v", err))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}
