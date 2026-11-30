//go:build !windows && !darwin

package main

// guardBinary is the guard's file name here.
const guardBinary = "guard"

// installDirs is where else to look for the guard and its config. Nowhere: the
// installer puts all three files in one directory.
func installDirs() []string { return nil }
