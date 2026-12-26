//go:build windows

package integrations

import "os/exec"

// Windows 没有进程组：只能杀进程本身，兜底靠 cmd.WaitDelay。
func setProcessGroup(*exec.Cmd) {}

func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
