package risk

import (
	"testing"

	"github.com/yi-nology/jumpserver-kit/model/jms"
)

// #58：包装器末尾缺值的截断命令（nsenter -t / systemd-run -p / watch -n）
// 曾让 skipFlags 返回 len(args)+1，调用方直接切片越界 panic。分类器面对
// 任何输入都只能是「返回一个档位」，不能崩掉整个 MCP 调用。
func TestP0TruncatedWrapperFlagsDoNotPanic(t *testing.T) {
	cmds := []string{
		"nsenter -t",
		"nsenter --target",
		"nsenter -S",
		"systemd-run -p",
		"systemd-run --unit",
		"watch -n",
		"watch --interval",
		"nsenter -t 1 -m --",
	}
	for _, cmd := range cmds {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Classify(%q) panicked: %v", cmd, r)
				}
			}()
			_ = Classify(cmd)
		}()
	}
}

// #59：高危命令经由包装器长选项 / 容器全局选项 / kubectl 全局选项 /
// awk/sed 的合法语法进入时，曾被误判 MODIFY（免确认放行）。全部必须
// 落 DANGEROUS。
func TestP0WrapperAndMiniLanguageBypassesAreDangerous(t *testing.T) {
	dangerous := []string{
		// sudo 的长选项
		"sudo --user root rm -rf /",
		"sudo --group wheel rm -rf /",
		"sudo --chdir /tmp rm -rf /",
		// env 的长选项与 -S 载荷
		"env --unset FOO rm -rf /",
		"env -S 'rm -rf /'",
		"env --split-string 'rm -rf /'",
		// docker / podman / nerdctl 的全局选项在子命令之前
		"docker --context prod exec web rm -rf /data",
		"docker -H tcp://1.2.3.4:2375 exec -i web sh",
		"podman --context prod exec web rm -rf /data",
		"nerdctl --host tcp://1.2.3.4:2375 exec web rm -rf /data",
		// kubectl 的全局选项
		"kubectl --as system:admin exec pod -- rm -rf /",
		"kubectl -s https://127.0.0.1:6443 --token abc exec pod -- rm -rf /",
		// awk 的 system ( 形态与变量重定向
		`awk 'BEGIN { system ("rm -rf /") }'`,
		`awk 'BEGIN { f="/tmp/pwn"; print "x" > f }'`,
		`awk 'BEGIN { print "x" >> f }'`,
		// sed 的 w 无空白路径形态
		"sed -n '1w/tmp/pwn' /etc/hosts",
		"sed -n '2,5w/tmp/pwn' /etc/hosts",
	}
	for _, cmd := range dangerous {
		if got := Classify(cmd); got != jms.CommandClass_DANGEROUS {
			t.Errorf("Classify(%q) = %s, want DANGEROUS", cmd, got)
		}
	}
}

// 对照组：同一批包装器与 mini-language 的日常写法不能凭空升级。
func TestP0WrapperAndMiniLanguageCalmControls(t *testing.T) {
	calm := map[string]jms.CommandClass{
		"sudo --user root ls /tmp":                       jms.CommandClass_MODIFY,
		"env --unset FOO echo hi":                        jms.CommandClass_MODIFY,
		"env -S 'echo hi'":                               jms.CommandClass_MODIFY,
		"docker --context prod exec web ls /data":        jms.CommandClass_MODIFY,
		"kubectl --as system:admin exec pod -- ls /data": jms.CommandClass_MODIFY,
		"awk 'BEGIN { print 1 }' /etc/hosts":             jms.CommandClass_MODIFY,
		"awk '$3 > 100 {print}' /var/log/disk.log":       jms.CommandClass_MODIFY,
		"sed -n '/w/d' /etc/hosts":                       jms.CommandClass_MODIFY,
		"sed 's/eval/e/' /etc/hosts":                     jms.CommandClass_MODIFY,
	}
	for cmd, want := range calm {
		if got := Classify(cmd); got != want {
			t.Errorf("Classify(%q) = %s, want %s", cmd, got, want)
		}
	}
}
