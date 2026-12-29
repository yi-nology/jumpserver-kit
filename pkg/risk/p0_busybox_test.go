package risk

import (
	"testing"

	"github.com/yi-nology/jumpserver-kit/model/jms"
)

// #75：busybox/toybox 是多调用二进制，首个非旗标操作数是 applet，其余参数
// 交给 applet 执行——必须剥壳后按 applet 的实际语义判定，而不是只看外层
// 命令名 busybox（落地为 MODIFY 免确认）。
func TestP0MulticallWrapperIsPeeled(t *testing.T) {
	dangerous := []string{
		"busybox sh -c 'rm -rf /x'",
		"busybox ash -c 'rm -rf /x'",
		"busybox bash -c 'rm -rf /x'",
		"busybox rm -rf /x",
		"busybox rm -r /x",
		"/bin/busybox sh -c 'rm -rf /x'",
		"env busybox sh -c 'rm -rf /x'",
		"sudo busybox sh -c 'rm -rf /x'",
		"sudo -n busybox rm -rf /x",
		`busybox awk 'BEGIN{system("id")}'`,
		"busybox dd if=/dev/zero of=/dev/sda",
		"toybox sh -c 'rm -rf /x'",
		"toybox rm -rf /x",
	}
	for _, cmd := range dangerous {
		if got := Classify(cmd); got != jms.CommandClass_DANGEROUS {
			t.Errorf("Classify(%q) = %s, want DANGEROUS", cmd, got)
		}
	}
	calm := map[string]jms.CommandClass{
		"busybox ls /tmp":         jms.CommandClass_MODIFY,
		"busybox":                 jms.CommandClass_MODIFY,
		"busybox --list":          jms.CommandClass_MODIFY,
		"busybox sh -c 'ls /tmp'": jms.CommandClass_MODIFY,
		"busybox rm -f /tmp/x":    jms.CommandClass_MODIFY,
		"toybox ls /tmp":          jms.CommandClass_MODIFY,
	}
	for cmd, want := range calm {
		if got := Classify(cmd); got != want {
			t.Errorf("Classify(%q) = %s, want %s", cmd, got, want)
		}
	}
}
