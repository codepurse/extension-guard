//go:build darwin

package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// The macOS half of the extension lock.
//
// A browser on a Mac reads its enterprise policy through CFPreferences, from a
// property list named after its bundle identifier. Which directory that list is
// in decides what it is worth, and the two families differ:
//
//   - Chromium (Chrome, Edge, Brave) accepts ExtensionInstallForcelist only as a
//     *mandatory* policy, and on a Mac mandatory means forced: a value in
//     /Library/Managed Preferences. The same key in /Library/Preferences is read
//     as a recommendation, and a recommended forcelist is ignored.
//   - The Firefox family reads its policies from wherever CFPreferences finds
//     them once EnterprisePoliciesEnabled is true, /Library/Preferences included.
//
// /Library/Managed Preferences is where an MDM profile's settings land, and on a
// Mac that is not enrolled in one macOS clears it at startup. Nothing about that
// is a surprise to this program: it is the registry key anybody can delete all
// over again, and the answer is the same - the lock is not the file, it is the
// daemon that puts the file back. It starts at boot and writes on start, the
// watcher re-applies within seconds of a change, and the backstop covers the
// rest (see internal/watcher and internal/guardsvc).
//
// The Firefox family is written to both directories for a different reason. The
// managed copy cannot be overridden from a user's own ~/Library/Preferences,
// which a plain /Library/Preferences value can; the plain copy survives the
// restart that clears the managed one. Verify counts a browser as locked only
// when both are right.
//
// None of these files is the guard's alone. A managed-preferences list is one
// file per application, shared with whatever an administrator or a real profile
// put there, so every write is a merge that touches the guard's own keys and
// entries and nothing else - the same bargain the Windows writer keeps with a
// registry key it did not create.

// The two preference directories. Vars, not constants, for one reason: a test
// must be able to point them at a temporary directory, because the real ones are
// what decides how the browsers on the machine running the test behave.
var (
	managedPrefsDir = "/Library/Managed Preferences"
	systemPrefsDir  = "/Library/Preferences"
)

// firefoxDomain is Firefox's preference domain. A fork's is read out of its own
// bundle - see gecko_darwin.go.
const firefoxDomain = "org.mozilla.firefox"

// chromiumDomain is each Chromium browser's preference domain, which is its
// bundle identifier.
var chromiumDomain = map[Kind]string{
	Chrome: "com.google.Chrome",
	Edge:   "com.microsoft.Edge",
	Brave:  "com.brave.Browser",
}

// macAppNames is the application bundle that says each built-in browser is
// installed. A discovered Firefox fork is installed by definition - being found
// is how it came to be listed.
var macAppNames = map[Kind][]string{
	Chrome:  {"Google Chrome.app"},
	Edge:    {"Microsoft Edge.app"},
	Brave:   {"Brave Browser.app"},
	Firefox: {"Firefox.app"},
}

// chromiumPrefsPath locates a built-in Chromium browser’s managed preferences.
func chromiumPrefsPath(k Kind) string {
	return filepath.Join(managedPrefsDir, chromiumDomain[k]+".plist")
}

// geckoPrefsPaths is both places a Firefox-family browser's policies are
// written, managed first. See the top of this file for why there are two.
func geckoPrefsPaths(g GeckoBrowser) []string {
	return []string{
		filepath.Join(managedPrefsDir, g.Root+".plist"),
		filepath.Join(systemPrefsDir, g.Root+".plist"),
	}
}

// WatchedFiles is every file the guard's policy lives in on this machine, for
// the tamper watcher. It includes files that do not exist yet: one appearing is
// as much a change as one being edited.
func WatchedFiles() []string {
	var out []string
	for _, k := range ChromiumKinds {
		out = append(out, chromiumPrefsPath(k))
	}
	for _, g := range geckoBrowsers() {
		out = append(out, geckoPrefsPaths(g)...)
	}
	return out
}

const (
	maxPlistBytes = 4 << 20
	adminGroupID  = 80
)

// trustedMacPath checks ownership and mode without following a symlink. The
// local administrator group is trusted for system-wide application bundles.
func trustedMacPath(path string, owner uint32, directory, allowAdminWrite bool) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if directory && !info.IsDir() || !directory && !info.Mode().IsRegular() {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != owner || info.Mode().Perm()&0o002 != 0 {
		return false
	}
	return info.Mode().Perm()&0o020 == 0 || allowAdminWrite && stat.Gid == adminGroupID
}

// readRegularMacFile opens one regular file without following a symlink or
// blocking on a special file. The size cap also applies if it grows while read.
func readRegularMacFile(path string, limit int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file within the size limit", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeded the size limit", path)
	}
	return data, err
}

// plistOutput caps the XML produced by plutil, including binary expansion.
type plistOutput struct{ buffer bytes.Buffer }

// Write stops accepting converter output at the property-list size limit.
func (b *plistOutput) Write(p []byte) (int, error) {
	if len(p) > maxPlistBytes-b.buffer.Len() {
		return 0, errors.New("converted property list exceeds the size limit")
	}
	return b.buffer.Write(p)
}

// convertPlist turns a regular property list into XML using a bounded read and
// the system converter. Passing the bytes on stdin leaves path resolution to Go.
func convertPlist(path string) ([]byte, error) {
	data, err := readRegularMacFile(path, maxPlistBytes)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("<")) {
		return data, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out plistOutput
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "--", "-")
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("plutil: %w %s", err, strings.TrimSpace(stderr.String()))
	}
	return out.buffer.Bytes(), nil
}

// flushPrefs makes the preferences daemon forget what it has cached.
//
// cfprefsd answers every CFPreferences read on the machine and does not watch
// the files underneath it, so a list rewritten on disk is not what a browser
// sees until the daemon is restarted - launchd brings it straight back. It is a
// blunt instrument and is used accordingly: once per reconcile, and only when
// that reconcile actually changed a file.
var flushPrefs = func() {
	_ = exec.Command("/usr/bin/killall", "cfprefsd").Run()
}

// readPrefs loads a preference list as a document. A file that is not there is
// an empty document; a file that is there and cannot be understood is an error,
// because the caller is about to write back whatever this returns.
func readPrefs(path string) (map[string]any, error) {
	data, err := convertPlist(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	doc, err := decodePlist(data)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return doc, nil
}

// peekPrefs is readPrefs for a caller that only looks: anything unreadable is an
// empty document, which a verify reports as the policy being missing.
func peekPrefs(path string) map[string]any {
	doc, err := readPrefs(path)
	if err != nil || doc == nil {
		return map[string]any{}
	}
	return doc
}

// updatePrefs applies edit to one preference list and writes it back only if
// that changed something. It reports whether it wrote.
//
// Not writing an unchanged file is load-bearing twice. The watcher treats a
// change to these files as tamper and calls back into Apply, so a write on every
// pass would be a loop; and every real write costs a cfprefsd restart.
//
// A change that empties a list removes it. Already-empty files are left alone.
func updatePrefs(path string, edit func(doc map[string]any)) (bool, error) {
	dir := filepath.Dir(path)
	if _, err := os.Lstat(dir); err == nil {
		if !trustedMacPath(dir, uint32(os.Geteuid()), true, false) {
			return false, fmt.Errorf("unsafe preference directory: %s", dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	doc, err := readPrefs(path)
	if err != nil {
		return false, err
	}
	before, err := encodePlist(doc)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	edit(doc)
	after, err := encodePlist(doc)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if bytes.Equal(before, after) {
		return false, nil
	}
	if len(doc) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		return true, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	if err := writeFileAtomic(path, after); err != nil {
		return false, err
	}
	return true, nil
}

// reconciler collects the outcome of a pass over several files: the errors, and
// whether anything was written, which is what decides the one cfprefsd flush at
// the end.
type reconciler struct {
	errs    []string
	changed bool
}

// update reconciles one file and records any write or error.
func (r *reconciler) update(label, path string, edit func(doc map[string]any)) {
	wrote, err := updatePrefs(path, edit)
	if err != nil {
		r.errs = append(r.errs, fmt.Sprintf("%s: %v", label, err))
	}
	r.changed = r.changed || wrote
}

// finish refreshes the preference cache after writes and reports accumulated errors.
func (r *reconciler) finish() error {
	if r.changed {
		flushPrefs()
	}
	if len(r.errs) > 0 {
		return errors.New(strings.Join(r.errs, "; "))
	}
	return nil
}

// Apply reconciles the force-install policy with cfg across every browser:
// every enabled extension is written, and every disabled one removed. Writing
// for a browser that is not installed is harmless. Requires root.
func Apply(cfg Config) error {
	var r reconciler
	for _, k := range ChromiumKinds {
		want := chromiumForcelistValues(cfg.Targets(k))
		drop := chromiumIDs(cfg.InactiveTargets(k))
		r.update(string(k), chromiumPrefsPath(k), func(doc map[string]any) {
			setForcelist(doc, want, drop)
		})
	}
	for _, g := range geckoBrowsers() {
		configured := configuredFirefox(cfg.Targets(g.Kind))
		inactive := cfg.InactiveTargets(g.Kind)
		if len(configured) == 0 && len(inactive) == 0 {
			continue // not configured - leave the browser's list alone
		}
		for _, path := range geckoPrefsPaths(g) {
			r.update(string(g.Kind), path, func(doc map[string]any) {
				setGeckoExtensions(doc, configured, inactive)
			})
		}
	}
	return r.finish()
}

// Remove lifts the force-install policy for every extension the config names,
// enabled or not, and leaves every entry it does not name where it was.
func Remove(cfg Config) error {
	var r reconciler
	for _, k := range ChromiumKinds {
		drop := chromiumIDs(append(cfg.Targets(k), cfg.InactiveTargets(k)...))
		r.update(string(k), chromiumPrefsPath(k), func(doc map[string]any) {
			setForcelist(doc, nil, drop)
		})
	}
	for _, g := range geckoBrowsers() {
		all := append(cfg.Targets(g.Kind), cfg.InactiveTargets(g.Kind)...)
		for _, path := range geckoPrefsPaths(g) {
			r.update(string(g.Kind), path, func(doc map[string]any) {
				setGeckoExtensions(doc, nil, all)
			})
		}
	}
	return r.finish()
}

// Verify reports the lock status of each browser. A browser is Locked only when
// every extension configured for it is force-installed.
func Verify(cfg Config) []Status {
	installed := DetectBrowsers()
	gecko := geckoBrowsers()
	out := make([]Status, 0, len(ChromiumKinds)+len(gecko))
	for _, k := range ChromiumKinds {
		targets := cfg.Targets(k)
		s := Status{Kind: k, Installed: installed[k]}
		wants := chromiumForcelistValues(targets)
		matched := forcelistMatches(peekPrefs(chromiumPrefsPath(k)), wants)
		out = append(out, lockStatusExt(s, matched, len(wants), len(targets)))
	}
	for _, g := range gecko {
		targets := cfg.Targets(g.Kind)
		s := Status{Kind: g.Kind, Installed: installed[g.Kind]}
		configured := configuredFirefox(targets)
		paths := geckoPrefsPaths(g)
		managed, system := peekPrefs(paths[0]), peekPrefs(paths[1])
		matched := 0
		for _, t := range configured {
			if geckoTargetMatches(managed, t) && geckoTargetMatches(system, t) {
				matched++
			}
		}
		out = append(out, lockStatusExt(s, matched, len(configured), len(targets)))
	}
	return out
}

// macAppDirs is where application bundles are looked for. A var so a test can
// describe a machine instead of reading the one it runs on.
var macAppDirs = defaultAppDirs

// defaultAppDirs is /Applications and every user's own ~/Applications. Every
// user's, not the caller's: the service runs as root, whose home holds no
// browsers, and a browser installed for one account is still a browser on the
// machine.
func defaultAppDirs() []string {
	dirs := []string{"/Applications"}
	if perUser, err := filepath.Glob("/Users/*/Applications"); err == nil {
		dirs = append(dirs, perUser...)
	}
	return dirs
}

// DetectBrowsers reports which supported browsers are installed, by looking for
// their application bundles.
func DetectBrowsers() map[Kind]bool {
	out := map[Kind]bool{}
	dirs := macAppDirs()
	for _, k := range AllKinds() {
		out[k] = false
		for _, name := range macAppNames[k] {
			for _, dir := range dirs {
				if info, err := os.Stat(filepath.Join(dir, name)); err == nil && info.IsDir() {
					out[k] = true
				}
			}
		}
	}
	for _, g := range geckoBrowsers() {
		if g.Image != "" && g.Kind != Firefox {
			out[g.Kind] = true
		}
	}
	return out
}
