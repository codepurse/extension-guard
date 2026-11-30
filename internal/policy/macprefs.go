package policy

import "strings"

// The edits the macOS writer makes to a preference list, as functions from a
// document to a document.
//
// They are apart from policy_darwin.go, and carry no build tag, so that they can
// be tested on the machine the code is built on. Everything that decides what a
// browser on a Mac is told is here; what is left in the darwin file is which
// file to open. That split is the only reason a change to this logic can be
// checked without a Mac to hand.
//
// Every one of them edits in place and touches only what the guard owns: these
// lists are shared with whatever an administrator put in them.

// The key names are repeated in policy_darwin.go's constants on purpose - this
// file compiles on Linux and Windows, which each have a forcelistKey of their
// own meaning something slightly different.
const (
	macForcelistKey     = "ExtensionInstallForcelist"
	macGeckoEnabledKey  = "EnterprisePoliciesEnabled"
	macGeckoSettingsKey = "ExtensionSettings"
)

// chromiumIDs is the extension ids of a list of targets, for the entries that
// have to go.
func chromiumIDs(targets []Target) []string {
	var out []string
	for _, t := range targets {
		if t.ExtensionID != "" && !isPlaceholder(t.ExtensionID) {
			out = append(out, t.ExtensionID)
		}
	}
	return out
}

// forcelistID is the extension id of one "<id>;<update url>" entry.
func forcelistID(entry string) string {
	id, _, _ := strings.Cut(entry, ";")
	return strings.TrimSpace(id)
}

// plistStrings reads an array of strings out of a decoded document, ignoring
// anything in it that is not one.
func plistStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// setForcelist makes a Chromium list carry every entry in want and none for an
// id in drop, keeping whatever else is in it in the order it was in.
//
// An entry for a wanted id under a different update URL is replaced rather than
// joined: two entries for one id is a list the browser has to choose from, and
// the guard's is the one the config asks for. An entry for an id the guard has
// never been told about is somebody else's and stays.
func setForcelist(doc map[string]any, want, drop []string) {
	gone := map[string]bool{}
	for _, id := range drop {
		gone[id] = true
	}
	wanted := map[string]string{} // id -> the entry wanted for it
	for _, w := range want {
		wanted[forcelistID(w)] = w
		delete(gone, forcelistID(w))
	}
	var out []any
	placed := map[string]bool{}
	list, _ := doc[macForcelistKey].([]any)
	for _, item := range list {
		entry, ok := item.(string)
		if !ok {
			out = append(out, item)
			continue
		}
		id := forcelistID(entry)
		if gone[id] {
			continue
		}
		if w, ok := wanted[id]; ok {
			if !placed[id] {
				out = append(out, w)
				placed[id] = true
			}
			continue
		}
		out = append(out, entry)
	}
	for _, w := range want {
		if id := forcelistID(w); !placed[id] {
			out = append(out, w)
			placed[id] = true
		}
	}
	if len(out) == 0 {
		delete(doc, macForcelistKey)
		return
	}
	doc[macForcelistKey] = out
}

// forcelistMatches counts how many of the wanted entries a list carries.
func forcelistMatches(doc map[string]any, want []string) int {
	present := map[string]string{}
	duplicated := map[string]bool{}
	for _, entry := range plistStrings(doc[macForcelistKey]) {
		id := forcelistID(entry)
		_, duplicated[id] = present[id]
		if duplicated[id] {
			continue
		}
		present[id] = entry
	}
	n := 0
	for _, w := range want {
		id := forcelistID(w)
		if present[id] == w && !duplicated[id] {
			n++
		}
	}
	return n
}

// setGeckoExtensions makes a Firefox-family list force-install every configured
// add-on and none of the dropped ones, and switches Mozilla's policy engine on
// for this list if there is now anything in it to read.
func setGeckoExtensions(doc map[string]any, configured, drop []Target) {
	settings, _ := doc[macGeckoSettingsKey].(map[string]any)
	if settings == nil {
		settings = map[string]any{}
	}
	for _, t := range drop {
		if t.AddonID != "" {
			delete(settings, t.AddonID)
		}
	}
	for _, t := range configured {
		settings[t.AddonID] = map[string]any{
			"installation_mode": "force_installed",
			"install_url":       t.InstallURL,
			// What makes the lock reach private windows too - see
			// geckoPrivateBrowsingValue in the Windows writer for why it is written
			// unconditionally. A property list has a boolean, so this is one.
			"private_browsing": true,
		}
	}
	if len(settings) == 0 {
		delete(doc, macGeckoSettingsKey)
	} else {
		doc[macGeckoSettingsKey] = settings
	}
	updateGeckoSwitch(doc, len(configured) > 0)
}

// updateGeckoSwitch enables Mozilla’s policy engine when required. If the
// engine switch is all that remains after removal, it is cleaned up with the
// policy. A document with unrelated preferences keeps its existing setting.
func updateGeckoSwitch(doc map[string]any, enable bool) {
	if enable {
		doc[macGeckoEnabledKey] = true
		return
	}
	if len(doc) == 1 {
		delete(doc, macGeckoEnabledKey)
	}
}

// geckoTargetMatches checks installation, source URL and private-window coverage
// for an individual add-on under an enabled Mozilla policy engine.
func geckoTargetMatches(doc map[string]any, target Target) bool {
	if doc[macGeckoEnabledKey] != true {
		return false
	}
	settings, _ := doc[macGeckoSettingsKey].(map[string]any)
	entry, _ := settings[target.AddonID].(map[string]any)
	return entry["installation_mode"] == "force_installed" &&
		entry["install_url"] == target.InstallURL && entry["private_browsing"] == true
}

// setOwnedKeys writes one browser's hardening into its list: every key the guard
// owns is set to the wanted value or removed, on every pass. That reconciles by
// construction - a knob turned off has its key removed on the next cycle without
// anything having to remember that it used to be on.
func setOwnedKeys(doc map[string]any, owned []string, want map[string]any) {
	for _, key := range owned {
		if val, ok := want[key]; ok {
			doc[key] = val
		} else {
			delete(doc, key)
		}
	}
}

// ownedKeysMatch counts how many wanted keys a list holds at the wanted value.
// compare is how two values are judged the same; it is passed in because the
// obvious one lives in a file this one cannot see on every platform.
func ownedKeysMatch(doc, want map[string]any, same func(a, b any) bool) int {
	n := 0
	for key, val := range want {
		if same(doc[key], val) {
			n++
		}
	}
	return n
}
