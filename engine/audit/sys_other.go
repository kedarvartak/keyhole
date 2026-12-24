//go:build !unix

package main

import (
	"os"
	"os/exec"
)

func isolate(*exec.Cmd) {}

func currentUmask() string { return "" }

// fileAccess reports nothing here: Go's mode bits do not reflect Windows ACLs.
func fileAccess(os.FileInfo) (string, bool) { return "", false }
