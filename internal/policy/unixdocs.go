//go:build linux || darwin

package policy

import "encoding/json"

// What a browser is asked for, separate from where it is written.
//
// Linux and macOS agree on everything in this file and on nothing below it: the
// same policy names, the same value types - a boolean is a boolean and an
// enumeration is a number, where the Windows registry has only DWORDs - written
// as managed-policy JSON on one and as a property list on the other. So the
// documents are built here once and each platform keeps only its own storage.

// The Firefox policy keys the guard owns. They exist for removal: the guard owns
// its own Chromium policy file outright, so clearing that is a file delete, but
// Firefox's document is shared and has to be edited key by key.
const (
	firefoxPrivateKey = "DisablePrivateBrowsing"
	firefoxDoHKey     = "DNSOverHTTPS"
)

// chromiumHardeningDoc is what one Chromium browser's policy file should contain.
// An empty map means the guard asks nothing of this browser - either no knob is on
// or none of the ones that are exist for it - and the file is removed rather than
// written empty.
//
// The JSON types are not the registry's. A managed policy file is read as JSON, so
// a boolean policy is a boolean and an enumerated one is a number; writing 1 for
// BrowserGuestModeEnabled would be a type error Chromium discards the whole file
// over.
func chromiumHardeningDoc(cfg Config, k Kind, h Hardening) map[string]any {
	doc := map[string]any{}
	if h.PrivateBrowsing && KnobSupported(KnobPrivateBrowsing, k) {
		doc["IncognitoModeAvailability"] = 1
		doc["BrowserGuestModeEnabled"] = false
		if k == Brave {
			doc["TorDisabled"] = true
		}
	}
	if h.PrivateExtensions {
		// A list here and a numbered subkey on Windows, which is the same policy
		// either way. Written only when there is something to require: an empty
		// array would be a policy saying "InPrivate needs nothing", which is what
		// not writing it already says.
		if ids := mandatoryPrivateIDs(cfg, k); len(ids) > 0 {
			doc["MandatoryExtensionsForInPrivateNavigation"] = ids
		}
	}
	return doc
}

// dohModeSecure is Chromium's DoH-only mode. Named here as well as in the Windows
// writer because the two platforms share no code and a string this load-bearing
// should not be spelled out twice in a row that reads the same either way.
const dohModeSecure = "secure"

// firefoxHardeningDoc is every policy key the guard sets in Firefox's shared
// policies.json, and its absence from this map is what removes it. It mirrors
// chromiumHardeningDoc so the two halves of one knob are written the same way.
func firefoxHardeningDoc(h Hardening) map[string]any {
	doc := map[string]any{}
	if h.PrivateBrowsing && KnobSupported(KnobPrivateBrowsing, Firefox) {
		doc[firefoxPrivateKey] = true
	}
	return doc
}

// notAvailableOr distinguishes "nobody asked" from "somebody asked and this
// browser cannot do it" - see verifyHardeningOne in hardening_windows.go for why
// that distinction is worth a branch.
func notAvailableOr(s Status, asked bool) Status {
	if asked {
		s.Detail = "not available in " + string(s.Kind)
		return s
	}
	return lockStatus(s, 0, 0)
}

func sameJSON(a, b any) bool {
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(ab) == string(bb)
}

// childMap returns parent[key] as a map, creating it if absent or the wrong type.
func childMap(parent map[string]any, key string) map[string]any {
	if m, ok := parent[key].(map[string]any); ok {
		return m
	}
	m := map[string]any{}
	parent[key] = m
	return m
}
