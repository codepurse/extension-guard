package policy

import (
	"reflect"
	"strings"
	"testing"
)

// The encoder and the decoder are each other's only witness on a build machine,
// so the first thing pinned is that a document survives the trip - with the
// types a browser policy actually uses, and the characters XML cares about.
func TestPlistRoundTripsAPolicyDocument(t *testing.T) {
	doc := map[string]any{
		"ExtensionInstallForcelist": []any{"abc;https://example.com/crx?a=1&b=2"},
		"IncognitoModeAvailability": int64(1),
		"BrowserGuestModeEnabled":   false,
		"EnterprisePoliciesEnabled": true,
		"ExtensionSettings": map[string]any{
			"addon@example.com": map[string]any{
				"installation_mode": "force_installed",
				"install_url":       "https://example.com/<latest>.xpi",
				"private_browsing":  true,
			},
		},
		"Empty":     map[string]any{},
		"EmptyList": []any{},
	}
	data, err := encodePlist(doc)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodePlist(data)
	if err != nil {
		t.Fatalf("decode what was just encoded: %v\n%s", err, data)
	}
	if !reflect.DeepEqual(got, doc) {
		t.Errorf("document changed in the round trip\n got: %#v\nwant: %#v", got, doc)
	}
}

// Whether a file is rewritten is decided by comparing bytes, so the same
// document must always encode to the same bytes - a map iterated in a different
// order each time would rewrite every policy file on every cycle.
func TestPlistEncodingIsStable(t *testing.T) {
	doc := map[string]any{}
	for _, k := range []string{"z", "a", "m", "b", "y", "c", "x", "d"} {
		doc[k] = map[string]any{"q": true, "p": "v", "r": int64(3)}
	}
	first, err := encodePlist(doc)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		again, _ := encodePlist(doc)
		if string(again) != string(first) {
			t.Fatal("the same document encoded differently twice")
		}
	}
	if !strings.Contains(string(first), "<key>a</key>") || strings.Index(string(first), "<key>a</key>") > strings.Index(string(first), "<key>z</key>") {
		t.Error("keys are not written in sorted order")
	}
}

// An enumerated policy has to arrive as an integer. A value that has been
// through encoding/json is a float64 whatever it started as, and written as a
// <real> the browser would discard it.
func TestPlistWritesWholeNumbersAsIntegers(t *testing.T) {
	data, err := encodePlist(map[string]any{"a": 1, "b": float64(1), "c": int64(1), "d": 1.5})
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if n := strings.Count(s, "<integer>1</integer>"); n != 3 {
		t.Errorf("want three integers, got %d in:\n%s", n, s)
	}
	if !strings.Contains(s, "<real>1.5</real>") {
		t.Errorf("a fraction was not written as a real:\n%s", s)
	}
}

// This is the shape plutil emits - tabs, a DOCTYPE, self-closing booleans - so
// it is the shape the decoder has to read without a Mac to check against.
func TestPlistDecodesWhatPlutilWrites(t *testing.T) {
	const in = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>org.mozilla.firefox</string>
	<key>Flag</key>
	<true/>
	<key>Off</key>
	<false/>
	<key>List</key>
	<array>
		<string>one</string>
		<integer>2</integer>
		<dict>
			<key>nested</key>
			<real>0.5</real>
		</dict>
	</array>
	<key>Blank</key>
	<string></string>
	<key>Amp</key>
	<string>a &amp; b &lt;c&gt;</string>
</dict>
</plist>
`
	got, err := decodePlist([]byte(in))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := map[string]any{
		"CFBundleIdentifier": "org.mozilla.firefox",
		"Flag":               true,
		"Off":                false,
		"List":               []any{"one", int64(2), map[string]any{"nested": plistReal(0.5)}},
		"Blank":              "",
		"Amp":                "a & b <c>",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\n got: %#v\nwant: %#v", got, want)
	}
}

// TestPlistPreservesForeignTypes protects shared configuration during a rewrite.
func TestPlistPreservesForeignTypes(t *testing.T) {
	const in = `<plist version="1.0"><dict><key>When</key><date>2026-01-01T00:00:00Z</date><key>Payload</key><data>AAEC</data><key>Ratio</key><real>1</real></dict></plist>`
	doc, err := decodePlist([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	doc["OurPolicy"] = true
	encoded, err := encodePlist(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, element := range []string{"<date>2026-01-01T00:00:00Z</date>", "<data>AAEC</data>", "<real>1</real>"} {
		if !strings.Contains(string(encoded), element) {
			t.Errorf("rewrite lost %s: %s", element, encoded)
		}
	}
}

func TestPlistRejectsDocumentsThatAreNotOne(t *testing.T) {
	for name, in := range map[string]string{
		"empty":                 "",
		"duplicate key":         `<plist><dict><key>a</key><true/><key>a</key><false/></dict></plist>`,
		"missing closing plist": `<plist><dict/>`,
		"extra value":           `<plist><dict/><dict/></plist>`,
		"trailing element":      `<plist><dict/></plist><extra/>`,
		"boolean body":          `<plist><dict><key>a</key><true>yes</true></dict></plist>`,
		"excessive depth": "<plist><dict><key>x</key>" + strings.Repeat("<array>", maxPlistDepth+1) +
			strings.Repeat("</array>", maxPlistDepth+1) + "</dict></plist>",
		"not xml":      "bplist00\x00\x01\x02",
		"wrong root":   `<html><body/></html>`,
		"array root":   `<plist version="1.0"><array><string>a</string></array></plist>`,
		"key no value": `<plist version="1.0"><dict><key>a</key></dict></plist>`,
		"truncated":    `<plist version="1.0"><dict><key>a</key><string>b`,
		"bad integer":  `<plist version="1.0"><dict><key>a</key><integer>one</integer></dict></plist>`,
	} {
		if _, err := decodePlist([]byte(in)); err == nil {
			t.Errorf("%s: decoded without an error", name)
		}
	}
}

func TestPlistRefusesAValueItHasNoFormFor(t *testing.T) {
	if _, err := encodePlist(map[string]any{"a": struct{}{}}); err == nil {
		t.Error("a struct was written into a property list")
	}
}

// FuzzPlistDecode checks that accepted documents remain decodable after encoding.
func FuzzPlistDecode(f *testing.F) {
	f.Add([]byte(`<plist><dict><key>a</key><true/></dict></plist>`))
	f.Add([]byte(`<plist><dict><key>a</key><array><string>&amp;</string></array></dict></plist>`))
	f.Add([]byte(`<plist><dict></array></plist>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := decodePlist(data)
		if err != nil {
			return
		}
		out, err := encodePlist(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodePlist(out); err != nil {
			t.Fatal(err)
		}
	})
}
