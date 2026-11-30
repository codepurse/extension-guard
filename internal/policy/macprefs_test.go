package policy

import (
	"reflect"
	"testing"
)

const (
	extA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	extB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	extZ = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" // somebody else's
	crx  = ";https://clients2.google.com/service/update2/crx"
)

func forcelist(doc map[string]any) []string { return plistStrings(doc[macForcelistKey]) }

// The list is shared. An entry the config never named was put there by an
// administrator or a real profile, and it has to come through every apply and
// every removal untouched and in place.
func TestForcelistKeepsEntriesItDoesNotOwn(t *testing.T) {
	doc := map[string]any{macForcelistKey: []any{extZ + crx}}
	setForcelist(doc, []string{extA + crx}, nil)
	if got, want := forcelist(doc), []string{extZ + crx, extA + crx}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after apply: %v, want %v", got, want)
	}
	setForcelist(doc, nil, []string{extA})
	if got, want := forcelist(doc), []string{extZ + crx}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after removal: %v, want %v", got, want)
	}
}

// Applying twice has to change nothing the second time, or every cycle would
// rewrite the file and the watcher would call it tamper.
func TestForcelistIsIdempotent(t *testing.T) {
	doc := map[string]any{}
	want := []string{extA + crx, extB + crx}
	setForcelist(doc, want, nil)
	first, _ := encodePlist(doc)
	setForcelist(doc, want, nil)
	second, _ := encodePlist(doc)
	if string(first) != string(second) {
		t.Errorf("a second apply changed the document:\n%s\n%s", first, second)
	}
	if got := forcelist(doc); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

// An extension switched off has to stop being force-installed, which is the
// half of reconciling that an append-only writer never does.
func TestForcelistDropsWhatWasSwitchedOff(t *testing.T) {
	doc := map[string]any{}
	setForcelist(doc, []string{extA + crx, extB + crx}, nil)
	setForcelist(doc, []string{extA + crx}, []string{extB})
	if got, want := forcelist(doc), []string{extA + crx}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// One id, one entry: a stale update URL for an extension the guard is asked to
// install is replaced where it stands rather than left beside the right one.
func TestForcelistReplacesAStaleEntryForAWantedID(t *testing.T) {
	doc := map[string]any{macForcelistKey: []any{extZ + crx, extA + ";https://old.example/crx", extA + ";https://older.example/crx"}}
	setForcelist(doc, []string{extA + crx}, nil)
	if got, want := forcelist(doc), []string{extZ + crx, extA + crx}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A list emptied by a removal is taken out altogether, so the file can be seen
// to hold nothing and be deleted - an empty array would keep it alive.
func TestForcelistRemovesTheKeyWhenNothingIsLeft(t *testing.T) {
	doc := map[string]any{}
	setForcelist(doc, []string{extA + crx}, nil)
	setForcelist(doc, nil, []string{extA})
	if _, ok := doc[macForcelistKey]; ok {
		t.Errorf("the key outlived its last entry: %#v", doc)
	}
	if len(doc) != 0 {
		t.Errorf("the document is not empty: %#v", doc)
	}
}

// Wanting an id beats dropping it, whatever order the caller built the two
// lists in.
func TestForcelistWantedWinsOverDropped(t *testing.T) {
	doc := map[string]any{}
	setForcelist(doc, []string{extA + crx}, []string{extA})
	if got := forcelist(doc); len(got) != 1 {
		t.Errorf("a wanted id was dropped: %v", got)
	}
}

func TestForcelistMatchesCountsExactEntries(t *testing.T) {
	doc := map[string]any{macForcelistKey: []any{extA + crx, extB + ";https://elsewhere.example/crx"}}
	if n := forcelistMatches(doc, []string{extA + crx, extB + crx}); n != 1 {
		t.Errorf("matched %d, want 1 - the second id is there under the wrong url", n)
	}
	if n := forcelistMatches(map[string]any{}, []string{extA + crx}); n != 0 {
		t.Errorf("matched %d in an empty document", n)
	}
}

func geckoTarget(id string) Target {
	return Target{AddonID: id, InstallURL: "https://addons.mozilla.org/firefox/downloads/latest/" + id + "/latest.xpi"}
}

// Mozilla's engine reads nothing from a list until EnterprisePoliciesEnabled is
// true, so an add-on written without the switch is an add-on that is not
// installed - and verify has to say so.
func TestGeckoExtensionsSwitchTheEngineOn(t *testing.T) {
	doc := map[string]any{}
	a := geckoTarget("a@example.com")
	setGeckoExtensions(doc, []Target{a}, nil)
	if doc[macGeckoEnabledKey] != true {
		t.Fatalf("the policy engine was not switched on: %#v", doc)
	}
	entry := doc[macGeckoSettingsKey].(map[string]any)["a@example.com"].(map[string]any)
	if entry["installation_mode"] != "force_installed" || entry["install_url"] != a.InstallURL || entry["private_browsing"] != true {
		t.Errorf("entry is wrong: %#v", entry)
	}
	if !geckoTargetMatches(doc, a) {
		t.Error("verify did not match the installed add-on")
	}
	doc[macGeckoEnabledKey] = false
	if geckoTargetMatches(doc, a) {
		t.Error("verify matched with the engine switched off")
	}
}

// Taking the guard's add-ons out of a list that held nothing else has to leave
// nothing at all - not an engine switched on over an empty dictionary.
func TestGeckoRemovalLeavesNothingOfTheGuardsBehind(t *testing.T) {
	doc := map[string]any{}
	a, b := geckoTarget("a@example.com"), geckoTarget("b@example.com")
	setGeckoExtensions(doc, []Target{a, b}, nil)
	setGeckoExtensions(doc, nil, []Target{a, b})
	if len(doc) != 0 {
		t.Errorf("left behind: %#v", doc)
	}
}

// And out of a list that held somebody else's policies, it has to leave exactly
// those - including the switch they depend on.
func TestGeckoRemovalKeepsForeignPolicies(t *testing.T) {
	doc := map[string]any{
		macGeckoEnabledKey: true,
		"DisableTelemetry": true,
		macGeckoSettingsKey: map[string]any{
			"other@example.com": map[string]any{"installation_mode": "blocked"},
		},
	}
	a := geckoTarget("a@example.com")
	setGeckoExtensions(doc, []Target{a}, nil)
	setGeckoExtensions(doc, nil, []Target{a})
	want := map[string]any{
		macGeckoEnabledKey: true,
		"DisableTelemetry": true,
		macGeckoSettingsKey: map[string]any{
			"other@example.com": map[string]any{"installation_mode": "blocked"},
		},
	}
	if !reflect.DeepEqual(doc, want) {
		t.Errorf("\n got: %#v\nwant: %#v", doc, want)
	}
}

func TestGeckoDropsAnAddonThatWasSwitchedOff(t *testing.T) {
	doc := map[string]any{}
	a, b := geckoTarget("a@example.com"), geckoTarget("b@example.com")
	setGeckoExtensions(doc, []Target{a, b}, nil)
	setGeckoExtensions(doc, []Target{a}, []Target{b})
	settings := doc[macGeckoSettingsKey].(map[string]any)
	if _, ok := settings["b@example.com"]; ok || len(settings) != 1 {
		t.Errorf("settings: %#v", settings)
	}
}

// A knob turned off has to have its key removed without anything remembering it
// was ever on, and a key the guard does not own has to be left alone either way.
func TestOwnedKeysAreSetOrRemovedEveryPass(t *testing.T) {
	owned := []string{"IncognitoModeAvailability", "BrowserGuestModeEnabled"}
	doc := map[string]any{"HomepageLocation": "https://example.com"}
	want := map[string]any{"IncognitoModeAvailability": 1, "BrowserGuestModeEnabled": false}
	setOwnedKeys(doc, owned, want)
	same := func(a, b any) bool { return reflect.DeepEqual(a, b) }
	if n := ownedKeysMatch(doc, want, same); n != 2 {
		t.Fatalf("matched %d of 2: %#v", n, doc)
	}
	setOwnedKeys(doc, owned, map[string]any{})
	if !reflect.DeepEqual(doc, map[string]any{"HomepageLocation": "https://example.com"}) {
		t.Errorf("after turning the knob off: %#v", doc)
	}
}

// False is a value, not an absence: BrowserGuestModeEnabled=false is the policy,
// and a document without the key must not be read as carrying it.
func TestOwnedKeysDoNotMatchAMissingFalse(t *testing.T) {
	want := map[string]any{"BrowserGuestModeEnabled": false}
	same := func(a, b any) bool { return reflect.DeepEqual(a, b) }
	if n := ownedKeysMatch(map[string]any{}, want, same); n != 0 {
		t.Errorf("a missing key matched a wanted false")
	}
}

func TestChromiumIDsSkipsWhatIsNotAnID(t *testing.T) {
	got := chromiumIDs([]Target{{ExtensionID: extA}, {}, {ExtensionID: "REPLACE_WITH_ID"}})
	if !reflect.DeepEqual(got, []string{extA}) {
		t.Errorf("got %v", got)
	}
}

// TestGeckoRemovalPreservesDisabledForeignPolicies checks that an unrelated
// Firefox preference is not enabled while removing the guard’s add-ons.
func TestGeckoRemovalPreservesDisabledForeignPolicies(t *testing.T) {
	doc := map[string]any{macGeckoEnabledKey: false, "DisableTelemetry": true}
	setGeckoExtensions(doc, nil, []Target{geckoTarget("missing@example.com")})
	if doc[macGeckoEnabledKey] != false {
		t.Fatalf("removal activated unrelated policy: %v", doc)
	}
}

// TestGeckoTargetRequiresEveryCondition independently breaks each requirement.
func TestGeckoTargetRequiresEveryCondition(t *testing.T) {
	target := geckoTarget("a@example.com")
	for _, field := range []string{"engine", "installation_mode", "install_url", "private_browsing"} {
		t.Run(field, func(t *testing.T) {
			doc := map[string]any{}
			setGeckoExtensions(doc, []Target{target}, nil)
			if !geckoTargetMatches(doc, target) {
				t.Fatal("baseline must match")
			}
			if field == "engine" {
				doc[macGeckoEnabledKey] = false
			} else {
				entry := doc[macGeckoSettingsKey].(map[string]any)[target.AddonID].(map[string]any)
				delete(entry, field)
			}
			if geckoTargetMatches(doc, target) {
				t.Fatal("incomplete policy matched")
			}
		})
	}
}

// TestForcelistVerificationRejectsDuplicateIDs checks contradictory policy.
func TestForcelistVerificationRejectsDuplicateIDs(t *testing.T) {
	doc := map[string]any{macForcelistKey: []any{extA + crx, extA + ";https://elsewhere.example/crx", extB + crx}}
	if n := forcelistMatches(doc, []string{extA + crx, extB + crx}); n != 1 {
		t.Fatalf("matched %d extensions, want 1", n)
	}
}
