//go:build darwin

package policy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Every test in this file runs against a temporary directory, and TestMain is
// what guarantees it rather than each test remembering to.
//
// The stakes are specific. The real directories are /Library/Managed Preferences
// and /Library/Preferences: a test that reached them as root would change which
// extensions the browsers on this machine force-install, and one that reached
// flushPrefs would restart the preferences daemon under every running app. So
// before any test runs, the directories point somewhere disposable, the flush is
// a counter, and the application scan sees an empty folder - and safeMac refuses
// to go on if any of that is not so.
//
// What stays real is plutil, deliberately. It only reads and converts, it is the
// one part of this that cannot be exercised on the build machine, and whether
// the files written here are files macOS accepts is the whole question.

var flushes int

func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "extension-guard-policy-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot make a temporary directory:", err)
		os.Exit(1)
	}
	managedPrefsDir = filepath.Join(root, "managed")
	systemPrefsDir = filepath.Join(root, "system")
	apps := filepath.Join(root, "apps")
	macAppDirs = func() []string { return []string{apps} }
	macSystemApplications, macBundleOwner = apps, uint32(os.Geteuid())
	flushPrefs = func() { flushes++ }
	resetGeckoBrowsers()
	code := m.Run()
	_ = os.RemoveAll(root)
	os.Exit(code)
}

// safeMac gives a test a clean machine of its own and returns its application
// directory.
func safeMac(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	managedPrefsDir = filepath.Join(root, "managed")
	systemPrefsDir = filepath.Join(root, "system")
	apps := filepath.Join(root, "apps")
	if err := os.MkdirAll(apps, 0o755); err != nil {
		t.Fatal(err)
	}
	macAppDirs = func() []string { return []string{apps} }
	macSystemApplications, macBundleOwner = apps, uint32(os.Geteuid())
	flushPrefs = func() { flushes++ }
	flushes = 0
	resetGeckoBrowsers()
	t.Cleanup(resetGeckoBrowsers)
	for _, dir := range []string{managedPrefsDir, systemPrefsDir} {
		if strings.HasPrefix(dir, "/Library") {
			t.Fatalf("refusing to run: %s is a real preference directory", dir)
		}
	}
	return apps
}

func testConfig() Config {
	return Config{Extensions: []Extension{{
		Name:    "one",
		Chrome:  Target{ExtensionID: extA, UpdateURL: "https://clients2.google.com/service/update2/crx"},
		Edge:    Target{ExtensionID: extB, UpdateURL: "https://edge.microsoft.com/extensionwebstorebase/v1/crx"},
		Brave:   Target{ExtensionID: extA, UpdateURL: "https://clients2.google.com/service/update2/crx"},
		Firefox: geckoTarget("one@example.com"),
	}}}
}

func statusOf(t *testing.T, list []Status, k Kind) Status {
	t.Helper()
	for _, s := range list {
		if s.Kind == k {
			return s
		}
	}
	t.Fatalf("no status row for %s in %+v", k, list)
	return Status{}
}

// lint asks macOS itself whether a file the guard wrote is a property list.
func lint(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("/usr/bin/plutil", "-lint", path).CombinedOutput(); err != nil {
		data, _ := os.ReadFile(path)
		t.Errorf("plutil rejects %s: %v %s\n%s", path, err, out, data)
	}
}

// The whole promise in one pass: apply writes every browser's list, verify then
// reads them back as locked, and macOS agrees the files are property lists.
func TestApplyLocksEveryBrowserAndVerifyAgrees(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	for _, s := range Verify(cfg) {
		if s.Locked {
			t.Fatalf("%s reads as locked before anything was applied", s.Kind)
		}
	}
	if err := Apply(cfg); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, k := range []Kind{Chrome, Edge, Brave, Firefox} {
		if s := statusOf(t, Verify(cfg), k); !s.Locked {
			t.Errorf("%s is not locked after apply: %+v", k, s)
		}
	}
	for _, path := range WatchedFiles() {
		lint(t, path)
	}
	if flushes != 1 {
		t.Errorf("the preferences cache was flushed %d times for one apply, want 1", flushes)
	}
}

// The Firefox family is written twice, and one copy is not a lock: the managed
// one is cleared by a restart, the plain one can be overridden by the user.
func TestFirefoxIsLockedOnlyWhenBothCopiesAreRight(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	paths := geckoPrefsPaths(builtinGecko[0])
	if len(paths) != 2 {
		t.Fatalf("want two copies, got %v", paths)
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("copy not written: %v", err)
		}
	}
	if err := os.Remove(paths[0]); err != nil {
		t.Fatal(err)
	}
	if s := statusOf(t, Verify(cfg), Firefox); s.Locked {
		t.Errorf("firefox reads as locked with the managed copy gone: %+v", s)
	}
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if s := statusOf(t, Verify(cfg), Firefox); !s.Locked {
		t.Errorf("a re-apply did not put the managed copy back: %+v", s)
	}
}

// A second apply with nothing changed must write nothing. The watcher reports a
// write to these files as tamper and calls Apply again, so a writer that always
// wrote would never stop - and each write costs a cfprefsd restart.
func TestASecondApplyWritesNothing(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	cfg.Hardening = &Hardening{PrivateBrowsing: true}
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if err := ApplyHardening(cfg); err != nil {
		t.Fatal(err)
	}
	before := map[string]os.FileInfo{}
	for _, p := range WatchedFiles() {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("not written: %v", err)
		}
		before[p] = info
	}
	flushes = 0
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if err := ApplyHardening(cfg); err != nil {
		t.Fatal(err)
	}
	if flushes != 0 {
		t.Errorf("an unchanged re-apply flushed the preferences cache %d times", flushes)
	}
	for p, was := range before {
		now, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(was, now) || !now.ModTime().Equal(was.ModTime()) {
			t.Errorf("%s was rewritten by an apply that changed nothing", filepath.Base(p))
		}
	}
}

// This is the event the platform is known for: on a Mac with no MDM the managed
// directory is cleared at startup. Verify has to notice, and one apply has to
// put everything back.
func TestApplyRecoversFromTheManagedDirectoryBeingCleared(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(managedPrefsDir); err != nil {
		t.Fatal(err)
	}
	for _, k := range []Kind{Chrome, Edge, Brave, Firefox} {
		if s := statusOf(t, Verify(cfg), k); s.Locked {
			t.Errorf("%s reads as locked with the managed directory gone", k)
		}
	}
	if err := Apply(cfg); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	for _, k := range []Kind{Chrome, Edge, Brave, Firefox} {
		if s := statusOf(t, Verify(cfg), k); !s.Locked {
			t.Errorf("%s was not restored: %+v", k, s)
		}
	}
}

// A list that has been through `defaults` or cfprefsd is binary. The guard has
// to read that, keep what somebody else put in it, and add its own - so this
// builds exactly such a file with plutil and merges into it.
func TestApplyMergesIntoABinaryListSomebodyElseWrote(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	path := chromiumPrefsPath(Chrome)
	seed, err := encodePlist(map[string]any{
		"HomepageLocation": "https://example.com",
		macForcelistKey:    []any{extZ + crx},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, seed, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/plutil", "-convert", "binary1", path).CombinedOutput(); err != nil {
		t.Fatalf("plutil could not make the binary list: %v %s", err, out)
	}
	if data, _ := os.ReadFile(path); !strings.HasPrefix(string(data), "bplist") {
		t.Fatal("the seed file is not binary, so this test proves nothing")
	}

	if err := Apply(cfg); err != nil {
		t.Fatalf("apply over a binary list: %v", err)
	}
	doc := peekPrefs(path)
	if doc["HomepageLocation"] != "https://example.com" {
		t.Errorf("somebody else's policy was lost: %#v", doc)
	}
	want := []string{extZ + crx, extA + ";https://clients2.google.com/service/update2/crx"}
	if got := forcelist(doc); !reflect.DeepEqual(got, want) {
		t.Errorf("forcelist is %v, want %v", got, want)
	}

	if err := Remove(cfg); err != nil {
		t.Fatalf("remove: %v", err)
	}
	doc = peekPrefs(path)
	if got := forcelist(doc); !reflect.DeepEqual(got, []string{extZ + crx}) {
		t.Errorf("after remove the forcelist is %v, want only the foreign entry", got)
	}
	if doc["HomepageLocation"] != "https://example.com" {
		t.Errorf("remove took somebody else's policy with it: %#v", doc)
	}
}

// Removing has to hand back a machine with no file of the guard's on it.
func TestRemoveLeavesNoFilesBehind(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	cfg.Hardening = &Hardening{PrivateBrowsing: true}
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if err := ApplyHardening(cfg); err != nil {
		t.Fatal(err)
	}
	if err := RemoveHardening(cfg); err != nil {
		t.Fatal(err)
	}
	if err := Remove(cfg); err != nil {
		t.Fatal(err)
	}
	for _, p := range WatchedFiles() {
		if _, err := os.Stat(p); err == nil {
			data, _ := os.ReadFile(p)
			t.Errorf("%s is still there:\n%s", p, data)
		}
	}
	for _, s := range Verify(cfg) {
		if s.Locked {
			t.Errorf("%s still reads as locked", s.Kind)
		}
	}
}

// A machine the guard asks nothing of is one it writes nothing to.
func TestApplyWithNothingConfiguredCreatesNothing(t *testing.T) {
	safeMac(t)
	if err := Apply(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := ApplyHardening(Config{}); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{managedPrefsDir, systemPrefsDir} {
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s was written to with nothing configured: %v", dir, entries)
		}
	}
	if flushes != 0 {
		t.Errorf("flushed %d times with nothing to write", flushes)
	}
}

// A list the guard cannot fully represent is refused, not overwritten: the value
// it could not read would be missing from what it wrote back.
func TestApplyRefusesToRewriteAListItCannotRead(t *testing.T) {
	safeMac(t)
	path := chromiumPrefsPath(Chrome)
	const foreign = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Stamp</key><broken/></dict></plist>
`
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	err := Apply(testConfig())
	if err == nil || !strings.Contains(err.Error(), "chrome") {
		t.Errorf("want an error naming chrome, got %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != foreign {
		t.Errorf("the unreadable list was changed:\n%s", data)
	}
	// One browser's unreadable list must not cost the others their lock.
	if s := statusOf(t, Verify(testConfig()), Edge); !s.Locked {
		t.Errorf("edge was not locked because chrome's list was unreadable: %+v", s)
	}
}

func TestHardeningIsWrittenVerifiedAndLifted(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	cfg.Hardening = &Hardening{PrivateBrowsing: true}
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if err := ApplyHardening(cfg); err != nil {
		t.Fatalf("harden: %v", err)
	}
	for _, k := range []Kind{Chrome, Edge, Brave, Firefox} {
		if s := statusOf(t, VerifyHardening(cfg), k); !s.Locked {
			t.Errorf("%s is not hardened: %+v", k, s)
		}
	}
	chrome := peekPrefs(chromiumPrefsPath(Chrome))
	if chrome["IncognitoModeAvailability"] != int64(1) || chrome["BrowserGuestModeEnabled"] != false {
		t.Errorf("chrome's list has the wrong types or values: %#v", chrome)
	}
	if brave := peekPrefs(chromiumPrefsPath(Brave)); brave["TorDisabled"] != true {
		t.Errorf("brave's Tor window was left open: %#v", brave)
	}
	for _, p := range WatchedFiles() {
		lint(t, p)
	}

	// Lifting the hardening must leave the extension lock exactly where it was -
	// the two writers share a file and neither may erase the other.
	if err := RemoveHardening(cfg); err != nil {
		t.Fatal(err)
	}
	for _, k := range []Kind{Chrome, Edge, Brave, Firefox} {
		if s := statusOf(t, VerifyHardening(cfg), k); s.Locked {
			t.Errorf("%s still reads as hardened", k)
		}
		if s := statusOf(t, Verify(cfg), k); !s.Locked {
			t.Errorf("lifting the hardening unlocked %s's extensions: %+v", k, s)
		}
	}
	if _, ok := peekPrefs(chromiumPrefsPath(Chrome))["IncognitoModeAvailability"]; ok {
		t.Error("the incognito key outlived the knob")
	}
}

// writeBundle makes an application bundle that says what it is the way a real
// one does: an application.ini and an Info.plist.
func writeBundle(t *testing.T, apps, file, appName, bundleID string) {
	t.Helper()
	contents := filepath.Join(apps, file, "Contents")
	if err := os.MkdirAll(filepath.Join(contents, "Resources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if appName != "" {
		ini := "[App]\nVendor=Example\nName=" + appName + "\n\n[Gecko]\nMinVersion=1\n"
		if err := os.WriteFile(filepath.Join(contents, "Resources", "application.ini"), []byte(ini), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	info, err := encodePlist(map[string]any{"CFBundleIdentifier": bundleID, "CFBundleExecutable": strings.ToLower(appName)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), info, 0o644); err != nil {
		t.Fatal(err)
	}
}

func geckoKindsFound() map[Kind]GeckoBrowser {
	out := map[Kind]GeckoBrowser{}
	for _, g := range geckoBrowsers() {
		out[g.Kind] = g
	}
	return out
}

// A fork nobody listed is covered because it says what it is called and where it
// reads its preferences - and is then written for like Firefox.
func TestAForkIsFoundByAskingItAndThenLocked(t *testing.T) {
	apps := safeMac(t)
	writeBundle(t, apps, "Zen.app", "Zen", "app.zen-browser.zen")
	writeBundle(t, apps, "Some Chromium Thing.app", "", "com.example.thing")
	resetGeckoBrowsers()

	found := geckoKindsFound()
	zen, ok := found[Zen]
	if !ok {
		t.Fatalf("zen was not discovered: %+v", found)
	}
	if zen.Root != "app.zen-browser.zen" || zen.Name != "Zen" {
		t.Errorf("zen was read wrong: %+v", zen)
	}
	if len(found) != 2 {
		t.Errorf("want firefox and zen, got %+v", found)
	}

	cfg := testConfig()
	if err := Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if s := statusOf(t, Verify(cfg), Zen); !s.Locked || !s.Installed {
		t.Errorf("zen is not locked and installed: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(managedPrefsDir, "app.zen-browser.zen.plist")); err != nil {
		t.Errorf("zen's list is not where zen reads it: %v", err)
	}
	if !DetectBrowsers()[Zen] {
		t.Error("a discovered fork is not reported as installed")
	}
}

// The name and the identifier both come out of a bundle a user may have written,
// and the identifier becomes a file name under /Library. Everything here has to
// be refused and left unmanaged.
func TestBundlesThatMustNotBeManaged(t *testing.T) {
	for name, tc := range map[string]struct{ appName, bundleID string }{
		"tor browser calling itself firefox": {"Firefox", "org.torproject.torbrowser"},
		"claims firefox's own list":          {"Sneaky", firefoxDomain},
		"claims chrome's list":               {"Sneaky", "com.google.Chrome"},
		"claims an apple domain":             {"Sneaky", "com.apple.Safari"},
		"path in the identifier":             {"Sneaky", "../../etc/x.y"},
		"slash in the identifier":            {"Sneaky", "a.b/c"},
		"no identifier":                      {"Sneaky", ""},
		"identifier with no dot":             {"Sneaky", "sneaky"},
		"path in the name":                   {"../Sneaky", "com.example.sneaky"},
	} {
		t.Run(name, func(t *testing.T) {
			apps := safeMac(t)
			writeBundle(t, apps, "Sneaky.app", tc.appName, tc.bundleID)
			resetGeckoBrowsers()
			if found := geckoBrowsers(); len(found) != 1 || found[0].Kind != Firefox || found[0].Root != firefoxDomain {
				t.Errorf("want only the built-in firefox, got %+v", found)
			}
		})
	}
}

func TestDetectBrowsersLooksForBundles(t *testing.T) {
	apps := safeMac(t)
	if err := os.MkdirAll(filepath.Join(apps, "Google Chrome.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := DetectBrowsers()
	if !got[Chrome] {
		t.Error("chrome's bundle is there and it was not detected")
	}
	if got[Edge] || got[Brave] || got[Firefox] {
		t.Errorf("browsers detected that are not installed: %v", got)
	}
}

// Nothing may be left in the directory but the list itself: a temp file that
// survived would be a file in /Library/Managed Preferences nobody removes.
func TestWritesLeaveNoTemporaryFiles(t *testing.T) {
	safeMac(t)
	if err := Apply(testConfig()); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{managedPrefsDir, systemPrefsDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".plist") {
				t.Errorf("stray file %s in %s", e.Name(), dir)
			}
			if info, err := e.Info(); err == nil && info.Mode().Perm() != 0o644 {
				t.Errorf("%s has mode %v, want 0644 so the browser can read it", e.Name(), info.Mode().Perm())
			}
		}
	}
}

// TestForkDiscoveryRejectsUntrustedMetadata checks a user-install and a writable
// machine-wide bundle without reading their metadata as a source of policy.
func TestForkDiscoveryRejectsUntrustedMetadata(t *testing.T) {
	for _, scenario := range []string{"per-user", "writable", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			apps := safeMac(t)
			dir := apps
			if scenario == "per-user" {
				dir = filepath.Join(t.TempDir(), "Applications")
			}
			writeBundle(t, dir, "Example.app", "Example", "com.example.browser")
			bundle := filepath.Join(dir, "Example.app")
			switch scenario {
			case "writable":
				if err := os.Chmod(bundle, 0o777); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				ini := filepath.Join(bundle, "Contents", "Resources", "application.ini")
				if err := os.Rename(ini, ini+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(ini+".original", ini); err != nil {
					t.Fatal(err)
				}
			}
			if _, ok := geckoBundle(bundle); ok {
				t.Fatal("untrusted bundle was allowed to select a policy domain")
			}
		})
	}
}

// TestPreferenceReconciliationRejectsSymlinks protects the file and its parent.
func TestPreferenceReconciliationRejectsSymlinks(t *testing.T) {
	for _, parent := range []bool{false, true} {
		t.Run(fmt.Sprintf("parent=%t", parent), func(t *testing.T) {
			safeMac(t)
			foreignDir := t.TempDir()
			domain := chromiumDomain[Chrome] + ".plist"
			data := []byte(plistHeader + "<dict/></plist>")
			foreign := filepath.Join(foreignDir, domain)
			if err := os.WriteFile(foreign, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if parent {
				if err := os.Symlink(foreignDir, managedPrefsDir); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.MkdirAll(managedPrefsDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(foreign, chromiumPrefsPath(Chrome)); err != nil {
					t.Fatal(err)
				}
			}
			if err := Apply(testConfig()); err == nil {
				t.Fatal("policy write accepted a symlink")
			}
			if got, err := os.ReadFile(foreign); err != nil || string(got) != string(data) {
				t.Fatalf("symlink target changed: %s, %v", got, err)
			}
		})
	}
}

// TestFirefoxCopiesMustAgreeOnTheSameAddon checks intersection, not copy counts.
func TestFirefoxCopiesMustAgreeOnTheSameAddon(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	cfg.Extensions = append(cfg.Extensions, Extension{Name: "two", Firefox: geckoTarget("two@example.com")})
	paths := geckoPrefsPaths(builtinGecko[0])
	for i, path := range paths {
		if _, err := updatePrefs(path, func(doc map[string]any) {
			setGeckoExtensions(doc, []Target{cfg.Extensions[i].Firefox}, nil)
		}); err != nil {
			t.Fatal(err)
		}
	}
	status := statusOf(t, Verify(cfg), Firefox)
	if status.Locked || strings.Contains(status.Detail, "partial") {
		t.Fatalf("disjoint copies reported an add-on as present in both: %+v", status)
	}
}

// TestMacRemovalPreservesUnownedPolicies covers controls managed by other tools.
func TestMacRemovalPreservesUnownedPolicies(t *testing.T) {
	safeMac(t)
	cfg := testConfig()
	path := geckoPrefsPaths(builtinGecko[0])[0]
	if _, err := updatePrefs(path, func(doc map[string]any) {
		doc[firefoxDoHKey] = map[string]any{"Enabled": true}
	}); err != nil {
		t.Fatal(err)
	}
	if err := RemoveHardening(cfg); err != nil {
		t.Fatal(err)
	}
	doc := peekPrefs(path)
	if doc[firefoxDoHKey] == nil || doc[macGeckoEnabledKey] != nil {
		t.Fatalf("hardening changed unrelated Firefox policy: %v", doc)
	}
}

// TestMacConfigRepairReplacesASymlink verifies the link’s target is untouched.
func TestMacConfigRepairReplacesASymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	target := filepath.Join(dir, "other")
	if err := os.WriteFile(target, []byte("unchanged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigMirror(path, []byte("config")); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{path: "config", target: "unchanged"} {
		got, err := os.ReadFile(file)
		if err != nil || string(got) != want {
			t.Errorf("%s: got %q, %v", file, got, err)
		}
	}
}
