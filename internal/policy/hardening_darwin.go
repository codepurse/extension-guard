//go:build darwin

package policy

// The macOS half of hardening.go. Same settings and the same documents as Linux
// (unixdocs.go), merged into the preference lists the extension writer already
// keeps - see policy_darwin.go for which lists those are and why.
//
// Sharing a list with the extension writer is safe here in a way sharing a file
// is not on Linux, where each enforcer rewrites its own file wholesale. Both
// writers on this platform edit a document in place and touch only their own
// keys, so neither can erase the other's.

// chromiumHardeningKeys is every key this file may set in a Chromium browser's
// list, which is what lets a pass remove the ones it no longer wants. Any key
// chromiumHardeningDoc can produce has to be here, or turning its knob off would
// leave it enforced.
var chromiumHardeningKeys = map[Kind][]string{
	Chrome: {"IncognitoModeAvailability", "BrowserGuestModeEnabled"},
	Edge:   {"IncognitoModeAvailability", "BrowserGuestModeEnabled", "MandatoryExtensionsForInPrivateNavigation"},
	Brave:  {"IncognitoModeAvailability", "BrowserGuestModeEnabled", "TorDisabled"},
}

// geckoHardeningKeys is the same list for the Firefox family.
var geckoHardeningKeys = []string{firefoxPrivateKey}

// ApplyHardening reconciles every browser's hardening policy with cfg. Requires
// root.
func ApplyHardening(cfg Config) error {
	return applyHardening(cfg, cfg.Hardened())
}

// RemoveHardening clears every setting the guard manages here, whatever the
// config currently asks for. Used on an authorized teardown and at the start of
// a pause.
func RemoveHardening(cfg Config) error {
	return applyHardening(cfg, Hardening{})
}

// applyHardening applies or lifts the requested controls on each supported browser.
func applyHardening(cfg Config, h Hardening) error {
	var r reconciler
	for _, k := range ChromiumKinds {
		want := chromiumHardeningDoc(cfg, k, h)
		r.update(string(k), chromiumPrefsPath(k), func(doc map[string]any) {
			setOwnedKeys(doc, chromiumHardeningKeys[k], want)
		})
	}
	want := firefoxHardeningDoc(h)
	for _, g := range geckoBrowsers() {
		for _, path := range geckoPrefsPaths(g) {
			r.update(string(g.Kind), path, func(doc map[string]any) {
				setOwnedKeys(doc, geckoHardeningKeys, want)
				updateGeckoSwitch(doc, len(want) > 0)
			})
		}
	}
	return r.finish()
}

// VerifyHardening reports, per browser, whether every setting the hardening asks
// for is present and correct.
func VerifyHardening(cfg Config) []Status {
	h := cfg.Hardened()
	installed := DetectBrowsers()
	gecko := geckoBrowsers()
	out := make([]Status, 0, len(ChromiumKinds)+len(gecko))
	for _, k := range ChromiumKinds {
		s := Status{Kind: k, Installed: installed[k]}
		want := chromiumHardeningDoc(cfg, k, h)
		if len(want) == 0 {
			out = append(out, notAvailableOr(s, h.Any()))
			continue
		}
		matched := ownedKeysMatch(peekPrefs(chromiumPrefsPath(k)), want, sameMacPolicy)
		out = append(out, lockStatus(s, matched, len(want)))
	}
	want := firefoxHardeningDoc(h)
	for _, g := range gecko {
		s := Status{Kind: g.Kind, Installed: installed[g.Kind]}
		if len(want) == 0 {
			out = append(out, notAvailableOr(s, h.Any()))
			continue
		}
		paths := geckoPrefsPaths(g)
		managed, system := peekPrefs(paths[0]), peekPrefs(paths[1])
		matched := 0
		if managed[macGeckoEnabledKey] == true && system[macGeckoEnabledKey] == true {
			for key, value := range want {
				if sameJSON(managed[key], value) && sameJSON(system[key], value) {
					matched++
				}
			}
		}
		out = append(out, lockStatus(s, matched, len(want)))
	}
	return out
}

// sameMacPolicy keeps integral real values distinct from integer policies.
func sameMacPolicy(actual, wanted any) bool {
	if _, real := actual.(plistReal); real {
		return false
	}
	return sameJSON(actual, wanted)
}
