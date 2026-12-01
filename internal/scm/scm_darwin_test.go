//go:build darwin

package scm

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// calls is every launchctl invocation a test made. Nothing in this package's
// tests reaches the real launchctl: isolate replaces it before the first test
// runs, because the real one can stop and start daemons on this machine.
var calls [][]string

// reply is what the stand-in launchctl answers, by verb.
var reply = map[string]struct {
	out string
	err error
}{}

func isolate() {
	launchctl = func(args ...string) ([]byte, error) {
		calls = append(calls, args)
		r := reply[args[0]]
		return []byte(r.out), r.err
	}
}

func resetLaunchctl(t *testing.T) {
	t.Helper()
	calls = nil
	reply = map[string]struct {
		out string
		err error
	}{}
}

func verbs() []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c[0])
	}
	return out
}

// The shape `launchctl print system/<label>` actually has. Only the state line
// is read; the rest is here so the parser is tested against the noise around it.
const printedRunning = `system/ExtensionGuard = {
	active count = 1
	path = /Library/LaunchDaemons/ExtensionGuard.plist
	type = LaunchDaemon
	state = running

	program = /Library/Application Support/ExtensionGuard/guard
	arguments = {
		/Library/Application Support/ExtensionGuard/guard
		-config
		run
	}
	pid = 412
}
`

func TestJobRunningReadsTheStateLine(t *testing.T) {
	if !jobRunning(printedRunning) {
		t.Error("a running job read as not running")
	}
	for name, out := range map[string]string{
		"not running": strings.Replace(printedRunning, "state = running", "state = not running", 1),
		"waiting":     strings.Replace(printedRunning, "state = running", "state = waiting", 1),
		"no state":    strings.Replace(printedRunning, "state = running", "", 1),
		"empty":       "",
		"error text":  "Could not find service \"ExtensionGuard\" in domain for system",
	} {
		if jobRunning(out) {
			t.Errorf("%s: read as running", name)
		}
	}
}

func TestIsRunningAsksAboutTheSystemDomain(t *testing.T) {
	resetLaunchctl(t)
	reply["print"] = struct {
		out string
		err error
	}{out: printedRunning}
	if !IsRunning("ExtensionGuard") {
		t.Error("not running, though launchctl said it was")
	}
	if want := [][]string{{"print", "system/ExtensionGuard"}}; !reflect.DeepEqual(calls, want) {
		t.Errorf("called %v, want %v", calls, want)
	}

	// A job launchd has never heard of makes print fail, and that is "not
	// running", not an error to pass on.
	resetLaunchctl(t)
	reply["print"] = struct {
		out string
		err error
	}{err: errors.New("exit status 113")}
	if IsRunning("ExtensionGuard") {
		t.Error("running, though launchctl could not find the job")
	}
}

func TestEnsureRunningLeavesARunningJobAlone(t *testing.T) {
	resetLaunchctl(t)
	reply["print"] = struct {
		out string
		err error
	}{out: printedRunning}
	action, err := EnsureRunning("ExtensionGuard")
	if err != nil || action != "ok" {
		t.Fatalf("got %q, %v", action, err)
	}
	for _, v := range verbs() {
		if v == "bootstrap" || v == "kickstart" {
			t.Errorf("a running job was sent %s", v)
		}
	}
}

// A stopped job has been unloaded, so it has to be loaded again before it can be
// started - and a failure to load must not stop the start being tried, because
// "already loaded" is one of the ways loading fails.
func TestEnsureRunningLoadsThenStartsAStoppedJob(t *testing.T) {
	resetLaunchctl(t)
	reply["print"] = struct {
		out string
		err error
	}{err: errors.New("exit status 113")}
	reply["bootstrap"] = struct {
		out string
		err error
	}{err: errors.New("exit status 5")}
	action, err := EnsureRunning("ExtensionGuard")
	if err != nil || action != "restarted" {
		t.Fatalf("got %q, %v", action, err)
	}
	if want := []string{"enable", "print", "bootstrap", "kickstart"}; !reflect.DeepEqual(verbs(), want) {
		t.Errorf("called %v, want %v", verbs(), want)
	}
	last := calls[len(calls)-1]
	if !reflect.DeepEqual(last, []string{"kickstart", "system/ExtensionGuard"}) {
		t.Errorf("kickstart was called as %v", last)
	}
	boot := calls[2]
	if !reflect.DeepEqual(boot, []string{"bootstrap", "system", "/Library/LaunchDaemons/ExtensionGuard.plist"}) {
		t.Errorf("bootstrap was called as %v", boot)
	}
}

func TestEnsureRunningReportsAJobThatWillNotStart(t *testing.T) {
	resetLaunchctl(t)
	reply["print"] = struct {
		out string
		err error
	}{err: errors.New("exit status 113")}
	reply["kickstart"] = struct {
		out string
		err error
	}{err: errors.New("exit status 1")}
	if _, err := EnsureRunning("ExtensionGuard"); err == nil {
		t.Error("a job that would not start was reported as started")
	}
}

func TestHardenEnablesTheJob(t *testing.T) {
	resetLaunchctl(t)
	if err := Harden("ExtensionGuard"); err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{"enable", "system/ExtensionGuard"}}; !reflect.DeepEqual(calls, want) {
		t.Errorf("called %v, want %v", calls, want)
	}
}
