//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The command line that is about to be run as root includes a password somebody
// typed. These are the strings that would end the quoting early if either layer
// trusted its input.
var hostile = []string{
	`plain`,
	`two words`,
	`it's`,
	`say "hi"`,
	`back\slash`,
	`$(echo injected)`,
	"`echo injected`",
	`'; echo injected; echo '`,
	`"; do shell script "echo injected`,
	`end\`,
	``,
}

// Each hostile string, quoted for the shell and handed to a real /bin/sh, has to
// come back as exactly itself: one argument, nothing run. This runs as the
// person running the tests and executes nothing but printf.
func TestShellQuoteSurvivesARealShell(t *testing.T) {
	for _, in := range hostile {
		out, err := exec.Command("/bin/sh", "-c", "printf '%s' "+shellQuote(in)).Output()
		if err != nil {
			t.Errorf("%q: the shell rejected the quoting: %v", in, err)
			continue
		}
		if string(out) != in {
			t.Errorf("%q came back from the shell as %q", in, out)
		}
	}
}

// And the same through both layers: the script is given to the real AppleScript
// interpreter with the administrator clause taken off, so it prompts for nothing
// and runs as the person running the tests. What comes back has to be the
// argument, byte for byte.
func TestBothLayersOfQuotingSurviveARealInterpreter(t *testing.T) {
	for _, in := range hostile {
		shell := "printf '%s' " + shellQuote(in)
		script := "do shell script " + appleScriptQuote(shell)
		out, err := exec.Command("/usr/bin/osascript", "-e", script).Output()
		if err != nil {
			t.Errorf("%q: osascript rejected the script: %v\n%s", in, err, script)
			continue
		}
		// osascript adds a newline of its own, and do shell script drops trailing
		// ones from what the command printed.
		if got := strings.TrimSuffix(string(out), "\n"); got != in {
			t.Errorf("%q came back as %q", in, got)
		}
	}
}

func TestElevatedScriptAsksForAdministratorAndReportsTheExitCode(t *testing.T) {
	script := elevatedScript("/Library/Application Support/ExtensionGuard/guard", []string{"-password-stdin", "disable"}, "/private/tmp/guard test/input")
	if !strings.HasPrefix(script, "do shell script \"") || !strings.HasSuffix(script, " with administrator privileges") {
		t.Errorf("not an administrator shell script: %s", script)
	}
	if !strings.Contains(script, "echo "+exitMarker+"$?") {
		t.Errorf("the exit code is not reported: %s", script)
	}
	if !strings.Contains(script, `'/Library/Application Support/ExtensionGuard/guard'`) {
		t.Errorf("a path with a space in it is not one argument: %s", script)
	}
}

// The shell half of the script, run for real without the privileges: a command
// that fails must still let the script succeed and carry its code back.
func TestTheExitCodeComesBackThroughTheScript(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want int
	}{{"/usr/bin/true", 0}, {"/usr/bin/false", 1}} {
		script := strings.TrimSuffix(elevatedScript(tc.cmd, nil, ""), " with administrator privileges")
		out, err := exec.Command("/usr/bin/osascript", "-e", script).Output()
		if err != nil {
			t.Fatalf("%s: the script itself failed: %v", tc.cmd, err)
		}
		code, ok := parseExit(string(out))
		if !ok || code != tc.want {
			t.Errorf("%s: got exit %d (found=%v) from %q, want %d", tc.cmd, code, ok, out, tc.want)
		}
	}
}

func TestParseExit(t *testing.T) {
	for in, want := range map[string]int{
		exitMarker + "0\n":              0,
		exitMarker + "3":                3,
		"noise\n" + exitMarker + "12\n": 12,
	} {
		if got, ok := parseExit(in); !ok || got != want {
			t.Errorf("%q: got %d, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "0", exitMarker, exitMarker + "x"} {
		if _, ok := parseExit(in); ok {
			t.Errorf("%q: read as an exit code", in)
		}
	}
}

// TestPasswordIsNotInArguments checks that only the stdin flag reaches the shell.
func TestPasswordIsNotInArguments(t *testing.T) {
	password := "sensitive \n \x00 value"
	args, got, ok := takePasswordArg([]string{"-config", "/safe", "-password", password, "disable"})
	if !ok || got != password || !reflect.DeepEqual(args, []string{"-config", "/safe", "-password-stdin", "disable"}) {
		t.Fatal("password argument was not extracted")
	}
	if script := elevatedScript("/safe/guard", args, "/pipe"); strings.Contains(script, "sensitive") {
		t.Fatal("credential was interpolated into AppleScript")
	}
}

// TestPasswordPipeTransfersBytes checks delivery and cancellation without elevation.
func TestPasswordPipeTransfersBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	const password = "line with 'quotes' \nfinal"
	result := make(chan error, 1)
	go func() { result <- sendPassword(ctx, path, password) }()
	reader := exec.CommandContext(ctx, "/bin/sh", "-c", "/bin/cat < "+shellQuote(path))
	got, err := reader.Output()
	if err != nil || string(got) != password {
		t.Fatalf("pipe delivery failed: %v", err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := sendPassword(ctx, path, password); err != context.Canceled {
		t.Fatalf("send without a reader returned %v", err)
	}
}

// TestInstalledGuardPathRejectsMutableInputs covers executable and config substitution.
func TestInstalledGuardPathRejectsMutableInputs(t *testing.T) {
	dir := t.TempDir()
	guard := filepath.Join(dir, guardBinary)
	config := filepath.Join(dir, "extension-ids.json")
	for path, mode := range map[string]os.FileMode{guard: 0o755, config: 0o644} {
		if err := os.WriteFile(path, nil, mode); err != nil {
			t.Fatal(err)
		}
	}
	owner := uint32(os.Geteuid())
	if got, err := installedGuardPath(dir, owner); err != nil || got != guard {
		t.Fatalf("trusted path rejected: %v", err)
	}
	if err := os.Chmod(config, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := installedGuardPath(dir, owner); err == nil {
		t.Fatal("writable config was accepted")
	}
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(guard, config); err != nil {
		t.Fatal(err)
	}
	if _, err := installedGuardPath(dir, owner); err == nil {
		t.Fatal("symlinked config was accepted")
	}
}

// TestMacStatusNamesSafari checks that the all-clear excludes an unmanaged Mac.
func TestMacStatusNamesSafari(t *testing.T) {
	ok, _, detail := verdict(Status{ServiceRunning: true}, 1, 1)
	if ok || !strings.Contains(detail, "Safari") {
		t.Fatalf("status hid the Safari gap: %q", detail)
	}
}

// TestMacAuthorizationOutcomes covers the privileged command without elevating.
func TestMacAuthorizationOutcomes(t *testing.T) {
	failure := errors.New("script failed")
	for _, tc := range []struct {
		name            string
		out, diagnostic string
		runErr, wantErr error
		code            int
	}{
		{name: "success", out: exitMarker + "0"},
		{name: "guard failure", out: exitMarker + "5", code: 5},
		{name: "cancelled", diagnostic: "User cancelled. (-128)", runErr: failure, wantErr: errElevationCancelled},
		{name: "interpreter failure", diagnostic: "could not start", runErr: failure},
		{name: "no status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"-config", "/user/config.json", "enable"}
			got, err := runGuardWithAuthorization("/trusted/guard", args, func(script string) (string, string, error) {
				if strings.Contains(script, "/user/config.json") || !strings.Contains(script, macInstallDir) {
					t.Error("authorization used the caller-supplied config")
				}
				return tc.out, tc.diagnostic, tc.runErr
			})
			if got != tc.code || (err != nil) != (tc.out == "") || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
				t.Errorf("unexpected authorization result: %d, %v", got, err)
			}
		})
	}
}

// TestMacAuthorizationTransfersPasswordToGuard executes the generated shell
// under the test user and verifies its standard input end to end.
func TestMacAuthorizationTransfersPasswordToGuard(t *testing.T) {
	dir := t.TempDir()
	helper := filepath.Join(dir, "guard")
	received := filepath.Join(dir, "received")
	shell := "#!/bin/sh\n/bin/cat > " + shellQuote(received) + "\n"
	if err := os.WriteFile(helper, []byte(shell), 0o700); err != nil {
		t.Fatal(err)
	}
	const password = "sensitive secret ' with spaces"
	args := []string{"-config", "/user/config.json", "-password", password, "disable"}
	code, err := runGuardWithAuthorization(helper, args, func(script string) (string, string, error) {
		if strings.Contains(script, password) {
			t.Error("credential entered the interpreter arguments")
		}
		return runAppleScript(strings.TrimSuffix(script, " with administrator privileges"))
	})
	if err != nil || code != 0 {
		t.Fatalf("authorization plumbing returned %d, %v", code, err)
	}
	got, err := os.ReadFile(received)
	if err != nil || string(got) != password {
		t.Fatalf("the password did not arrive on stdin: %v", err)
	}
}

// TestMacAuthorizationRejectsMalformedRequests checks validation before launch.
func TestMacAuthorizationRejectsMalformedRequests(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"-config", "/ignored", "-password", "", "disable"},
		{"-config", "/ignored", "-password", strings.Repeat("x", 73), "disable"},
	} {
		if _, err := runGuardWithAuthorization("/trusted/guard", args, func(string) (string, string, error) {
			t.Fatal("invalid request reached administrator authorization")
			return "", "", nil
		}); err == nil {
			t.Fatal("invalid request was accepted")
		}
	}
}
