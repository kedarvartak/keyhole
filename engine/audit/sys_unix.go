//go:build unix

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// isolate puts the program in its own process group so a timeout stops its
// helper processes too, and nothing outside that group.
func isolate(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// currentUmask can only be read by setting it, so it is restored at once.
func currentUmask() string {
	m := syscall.Umask(0o077)
	syscall.Umask(m)
	return fmt.Sprintf("%04o", m)
}

func fileAccess(st os.FileInfo) (mode string, otherReadable bool) {
	p := st.Mode().Perm()
	return fmt.Sprintf("%04o", p), p&0o004 != 0
}
