//go:build darwin

package policy

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Firefox has a fixed preference domain. Forks with known domains can be
// detected in per-user installs. Other forks can select a new system-wide
// preference domain only through metadata owned by a trusted account.
const zenDomain = "app.zen-browser.zen"

var macSystemApplications = "/Applications"
var macBundleOwner uint32

// builtinGecko holds browsers whose policy can be applied before installation.
var builtinGecko = []GeckoBrowser{
	{Kind: Firefox, Name: "Firefox", Root: firefoxDomain, Image: "firefox"},
}

// geckoCacheTTL bounds how stale the scan can be - see gecko_windows.go, whose
// reasoning is the same: this is asked for on every status row and every label,
// and walking /Applications for each would be absurd, while a browser installed
// a few seconds ago can wait for the next reconcile.
const geckoCacheTTL = 5 * time.Second

var (
	geckoMu     sync.Mutex
	geckoCached []GeckoBrowser
	geckoAt     time.Time
)

// geckoBrowsers returns the current, cached set of supported Firefox-family browsers.
func geckoBrowsers() []GeckoBrowser {
	geckoMu.Lock()
	defer geckoMu.Unlock()
	if geckoCached != nil && time.Since(geckoAt) < geckoCacheTTL {
		return geckoCached
	}
	geckoCached, geckoAt = scanGeckoBrowsers(), time.Now()
	return geckoCached
}

// resetGeckoBrowsers drops the cached scan, so a test that has just described a
// different machine is not answered from the last one.
func resetGeckoBrowsers() {
	geckoMu.Lock()
	defer geckoMu.Unlock()
	geckoCached, geckoAt = nil, time.Time{}
}

// readInfoPlist loads a bundle's Info.plist. The same conversion supports XML and binary plists.
func readInfoPlist(path string) (map[string]any, error) {
	data, err := convertPlist(path)
	if err != nil {
		return nil, err
	}
	return decodePlistLenient(data)
}

// scanGeckoBrowsers discovers trusted forks in a deterministic order.
func scanGeckoBrowsers() []GeckoBrowser {
	out := append([]GeckoBrowser(nil), builtinGecko...)
	seen := map[Kind]bool{}
	domains := map[string]bool{}
	for _, b := range out {
		seen[b.Kind] = true
		domains[strings.ToLower(b.Root)] = true
	}
	var bundles []string
	for _, dir := range macAppDirs() {
		found, _ := filepath.Glob(filepath.Join(dir, "*.app"))
		bundles = append(bundles, found...)
	}
	// Sorted so that when two bundles claim one name it is the same one that wins
	// every time, rather than whichever the directory listed first today.
	sort.Strings(bundles)
	for _, bundle := range bundles {
		g, ok := geckoBundle(bundle)
		// A name the guard already has is dropped rather than written twice. Tor
		// Browser is the case that matters: it calls itself Firefox, and what it
		// reads is not Firefox's list.
		if !ok || seen[g.Kind] || domains[strings.ToLower(g.Root)] {
			continue
		}
		seen[g.Kind] = true
		domains[strings.ToLower(g.Root)] = true
		out = append(out, g)
	}
	return out
}

// geckoBundle binds Zen to its known domain. For other forks, only a protected
// machine-wide bundle may supply a new preference domain to the root daemon.
func geckoBundle(bundle string) (GeckoBrowser, bool) {
	contents := filepath.Join(bundle, "Contents")
	resources := filepath.Join(contents, "Resources")
	iniPath := filepath.Join(resources, "application.ini")
	infoPath := filepath.Join(contents, "Info.plist")
	trusted := trustedGeckoMetadata(bundle, contents, resources, iniPath, infoPath)
	if !trusted {
		if filepath.Base(bundle) == "Zen.app" {
			if info, err := os.Lstat(bundle); err == nil && info.IsDir() {
				return GeckoBrowser{Kind: Zen, Name: "Zen", Root: zenDomain, Image: "zen"}, true
			}
		}
		return GeckoBrowser{}, false
	}

	ini, err := readRegularMacFile(iniPath, 64<<10)
	if err != nil {
		return GeckoBrowser{}, false
	}
	name := appNameFromINI(ini)
	kind, ok := geckoKindFor(name)
	if !ok {
		return GeckoBrowser{}, false
	}
	info, err := readInfoPlist(infoPath)
	if err != nil {
		return GeckoBrowser{}, false
	}
	domain, _ := info["CFBundleIdentifier"].(string)
	if !usableDomain(domain) || (kind == Zen) != (domain == zenDomain) {
		return GeckoBrowser{}, false
	}
	image, _ := info["CFBundleExecutable"].(string)
	if image == "" {
		image = strings.TrimSuffix(filepath.Base(bundle), ".app")
	}
	return GeckoBrowser{Kind: kind, Name: strings.TrimSpace(name), Root: domain, Image: image}, true
}

// trustedGeckoMetadata vets every component that can redirect metadata reads.
// Directory and file symlinks are excluded, even when their targets are trusted.
func trustedGeckoMetadata(bundle, contents, resources, iniPath, infoPath string) bool {
	if filepath.Dir(bundle) != macSystemApplications {
		return false
	}
	for _, dir := range []string{macSystemApplications, bundle, contents, resources} {
		if !trustedMacPath(dir, macBundleOwner, true, true) {
			return false
		}
	}
	return trustedMacPath(iniPath, macBundleOwner, false, true) &&
		trustedMacPath(infoPath, macBundleOwner, false, true)
}

// usableDomain decides whether a bundle identifier may become the name of a file
// the guard writes as root.
//
// Only letters, digits, dots and hyphens are accepted. Apple and built-in
// Chromium domains are reserved to keep policy writes scoped to browsers.
func usableDomain(domain string) bool {
	if domain == "" || len(domain) > 120 || !strings.Contains(domain, ".") {
		return false
	}
	for _, r := range domain {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-':
		default:
			return false
		}
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	lower := strings.ToLower(domain)
	if strings.HasPrefix(lower, "com.apple.") {
		return false
	}
	for _, d := range chromiumDomain {
		if strings.ToLower(d) == lower {
			return false
		}
	}
	return true
}
