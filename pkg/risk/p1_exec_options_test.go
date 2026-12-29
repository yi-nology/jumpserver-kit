package risk

import (
	"testing"

	"github.com/yi-nology/jumpserver-kit/model/jms"
)

// #76：命令自带的「执行选项」——tar 的 checkpoint-action/info-script、
// vim/vi/nvim 的 -c/--cmd/+cmd 与 socat 的 EXEC:/SYSTEM: 地址——会把载荷
// 交给子进程执行；缺规则时整族落 MODIFY 免确认。
func TestP1ExecOptionsAreDangerous(t *testing.T) {
	dangerous := []string{
		"tar --checkpoint=1 --checkpoint-action=exec='rm -rf /x' -cf /dev/null /dev/null",
		"tar --checkpoint-action=exec='rm -rf /x' -cf /dev/null /dev/null",
		"tar --checkpoint-action 'exec=rm -rf /x' -cf /dev/null /dev/null",
		"tar --to-command='rm -rf /x' -xf /tmp/a.tar",
		"vim -c ':!rm -rf /x' /tmp/f",
		"vim -c '!rm -rf /x' /tmp/f",
		"nvim -c ':!rm -rf /x' /tmp/f",
		"vi -c ':!rm -rf /x' /tmp/f",
		"vim '+!rm -rf /x' /tmp/f",
		"vim --cmd ':!rm -rf /x' /tmp/f",
		"vim -c \":call system('rm -rf /x')\" /tmp/f",
		"nvim --cmd=\":call system('rm -rf /x')\" /tmp/f",
		"socat TCP:127.0.0.1:1 EXEC:'rm -rf /x'",
		"socat TCP:127.0.0.1:1 SYSTEM:'rm -rf /x'",
		"socat - EXEC:'rm -rf /x'",
	}
	for _, cmd := range dangerous {
		if got := Classify(cmd); got != jms.CommandClass_DANGEROUS {
			t.Errorf("Classify(%q) = %s, want DANGEROUS", cmd, got)
		}
	}
	calm := map[string]jms.CommandClass{
		"tar -cf /tmp/a.tar /etc/hosts":                                      jms.CommandClass_MODIFY,
		"tar --checkpoint=1 --checkpoint-action=dot -cf /dev/null /dev/null": jms.CommandClass_MODIFY,
		"tar --to-command='ls' -xf /tmp/a.tar":                               jms.CommandClass_MODIFY,
		"vim -c ':set nu' /tmp/f":                                            jms.CommandClass_MODIFY,
		"vim /tmp/f":                                                         jms.CommandClass_MODIFY,
		"socat TCP:127.0.0.1:1 -":                                            jms.CommandClass_MODIFY,
	}
	for cmd, want := range calm {
		if got := Classify(cmd); got != want {
			t.Errorf("Classify(%q) = %s, want %s", cmd, got, want)
		}
	}
}
