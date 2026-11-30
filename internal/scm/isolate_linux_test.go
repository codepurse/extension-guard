//go:build linux

package scm

// isolate has nothing more to cut off on Linux: these tests only reach the state
// file, which TestMain has already moved.
func isolate() {}
