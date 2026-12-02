//go:build windows

package supervisor

import (
	"os"
	"os/exec"
)

func configureCommand(cmd *exec.Cmd) {}

func terminateProcess(p *os.Process) error {
	return p.Kill()
}

func killProcess(p *os.Process) error {
	return p.Kill()
}
