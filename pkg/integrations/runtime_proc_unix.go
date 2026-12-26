//go:build !windows

package integrations

import (
	"os/exec"
	"syscall"
)

// setProcessGroup 让被检查的进程自成一组：收尾时整组一起杀，它顺手拉起来的
// 子进程（占着管道、占着端口的）不会留下来拖住 Wait。
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killGroup 杀掉整个进程组；组已经不在了不算错误。
func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if err == syscall.ESRCH {
		return nil
	}
	return err
}
