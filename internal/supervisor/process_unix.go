//go:build !windows

package supervisor

import (
	"os"
	"os/exec"
	"syscall"
)

// configureCommand puts every child in its own process group so the
// supervisor can signal the whole tree (shell + providers) at once.
func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func terminateProcess(p *os.Process) error {
	return syscall.Kill(-p.Pid, syscall.SIGTERM)
}

func killProcess(p *os.Process) error {
	return syscall.Kill(-p.Pid, syscall.SIGKILL)
}
