//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codepurse/extension-guard/internal/auth"
	"golang.org/x/sys/unix"
)

// errElevationCancelled is returned when the user dismisses the password prompt.
var errElevationCancelled = errors.New("elevation cancelled")

// exitMarker is what the elevated shell prints after the guard's exit code. See
// elevatedScript.
const exitMarker = "extension-guard-exit:"

// runElevatedAndWait uses the native macOS administrator prompt.
func runElevatedAndWait(exe string, args []string, _ bool) (int, error) {
	return runGuardWithAuthorization(exe, args, runAppleScript)
}

// runGuardWithAuthorization binds the privileged command to the installed
// config, transfers a password if needed, and reports the shell's exit status.
func runGuardWithAuthorization(exe string, args []string, runScript func(string) (string, string, error)) (int, error) {
	if len(args) < 2 || args[0] != "-config" {
		return 0, errors.New("missing guard config argument")
	}
	// The status UI may display a development config. Only the installed config
	// can go to the root process, even if the app launched from a project folder.
	args = append([]string{"-config", filepath.Join(macInstallDir, "extension-ids.json")}, args[2:]...)
	args, password, hasPassword := takePasswordArg(args)
	if hasPassword && (len(password) == 0 || len(password) > auth.MaxLength) {
		return 0, fmt.Errorf("password must contain 1 to %d bytes", auth.MaxLength)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var input string
	if hasPassword {
		dir, err := os.MkdirTemp("", "extension-guard-auth-")
		if err != nil {
			return 0, err
		}
		defer os.RemoveAll(dir)
		input = filepath.Join(dir, "input")
		if err := unix.Mkfifo(input, 0o600); err != nil {
			return 0, err
		}
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			_ = sendPassword(ctx, input, password)
		}()
		defer func() {
			cancel()
			<-sent
		}()
	}

	stdout, stderr, err := runScript(elevatedScript(exe, args, input))
	if code, ok := parseExit(stdout); ok {
		return code, nil
	}
	if err != nil {
		// AppleScript error -128 is a dismissed authorization dialog.
		if strings.Contains(stderr, "-128") {
			return 0, errElevationCancelled
		}
		return 0, errors.New("could not run the guard as an administrator: " + strings.TrimSpace(stderr))
	}
	return 0, errors.New("the guard did not report how it finished")
}

// runAppleScript executes the program and captures output for result handling.
func runAppleScript(script string) (string, string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("/usr/bin/osascript", "-e", script)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// takePasswordArg moves the credential out of the root command’s argument list.
// The first option is always the trusted config, followed by optional flags.
func takePasswordArg(args []string) ([]string, string, bool) {
	if len(args) < 4 || args[2] != "-password" {
		return args, "", false
	}
	clean := append([]string{args[0], args[1], "-password-stdin"}, args[4:]...)
	return clean, args[3], true
}

// sendPassword waits for the elevated process to open the private named pipe.
// A cancelled authorization prompt ends the wait without writing a password.
func sendPassword(ctx context.Context, path, password string) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			f := os.NewFile(uintptr(fd), path)
			defer f.Close()
			_, err = f.WriteString(password)
			return err
		}
		if err != unix.ENXIO {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// elevatedScript quotes the shell command and returns its exit status. When
// present, input is a private pipe path, so no credential enters either the
// AppleScript or the shell’s command-line arguments.
func elevatedScript(exe string, args []string, input string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(exe))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	shell := strings.Join(parts, " ")
	if input != "" {
		shell += " < " + shellQuote(input)
	}
	shell += " >/dev/null 2>&1; echo " + exitMarker + "$?"
	return "do shell script " + appleScriptQuote(shell) + " with administrator privileges"
}

// shellQuote wraps a string in single quotes for /bin/sh, where nothing inside
// is special except the quote itself.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// appleScriptQuote wraps a string in double quotes for AppleScript, where a
// backslash and a double quote are the two characters that need escaping.
func appleScriptQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// parseExit reads the exit code elevatedScript had the shell print.
func parseExit(out string) (int, bool) {
	i := strings.LastIndex(out, exitMarker)
	if i < 0 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(out[i+len(exitMarker):]))
	if err != nil {
		return 0, false
	}
	return code, true
}
