package risk

import (
	"testing"

	"github.com/yi-nology/jumpserver-kit/model/jms"
)

// 判定缺席不得换一张免确认的通行证。
//
// 旧行为：解析器拒绝的命令与裸重定向写设备都归 UNKNOWN，而
// RequiresConfirmation 只认 DANGEROUS ⇒ 它们**不带 confirm 就跑**。
func TestAnUnseenCommandIsNotGivenAFreePass(t *testing.T) {
	for _, cmd := range []string{
		"rm -rf /x; (",
		"if then fi",
		"'unterminated",
		"> /dev/sda",
	} {
		got := Classify(cmd)
		if got != jms.CommandClass_DANGEROUS {
			t.Errorf("Classify(%q) = %s, want DANGEROUS — the classifier could not see it, "+
				"and \"not proven safe\" must not buy a free pass", cmd, got)
		}
		if !RequiresConfirmation(got) {
			t.Errorf("Classify(%q) = %s does not require confirmation", cmd, got)
		}
	}
}

// 解析得了、但没有任何可判的调用 ⇒ 仍然是 UNKNOWN（什么都没跑）。
func TestAParsedCommandWithNothingToJudgeStaysUnknown(t *testing.T) {
	for _, cmd := range []string{"", "   ", "FOO=bar"} {
		if got := Classify(cmd); got != jms.CommandClass_UNKNOWN {
			t.Errorf("Classify(%q) = %s, want UNKNOWN", cmd, got)
		}
	}
}

// 递归预算用尽 ⇒ fail closed（看不穿的嵌套不能免确认）。
func TestTheRecursionBudgetFailsClosed(t *testing.T) {
	if got := classify("ls /tmp", 7); got != jms.CommandClass_DANGEROUS {
		t.Errorf("classify beyond the recursion budget = %s, want DANGEROUS", got)
	}
}
