package risk

import (
	"testing"

	"github.com/yi-nology/jumpserver-kit/model/jms"
)

// #74：awk 的参数定位（旗标取值语义）与多条 -e 累积。带值短旗 -F: 自带值
// 不吞下一个词；-- 只作分隔符；多条 -e 的程序都要扫（任一危险即危险）。
func TestP0AwkProgramArgumentPositioning(t *testing.T) {
	dangerous := []string{
		`awk 'BEGIN{system("id")}'`,
		`awk -F: 'BEGIN{system("id")}'`,
		`awk -F, 'BEGIN{system("id")}'`,
		`awk -F. 'BEGIN{system("id")}'`,
		`awk -F: 'BEGIN{print "x" | "sh"}'`,
		`awk -v x=1 'BEGIN{system("rm -rf /x")}'`,
		`awk -e 'BEGIN{system("rm -rf /x")}' -e '1' /etc/passwd`,
		`awk -e '1' -e 'BEGIN{system("rm -rf /x")}' /etc/passwd`,
		`awk -- 'BEGIN{system("rm -rf /x")}'`,
		`awk --source 'BEGIN{system("rm -rf /x")}'`,
	}
	for _, cmd := range dangerous {
		if got := Classify(cmd); got != jms.CommandClass_DANGEROUS {
			t.Errorf("Classify(%q) = %s, want DANGEROUS", cmd, got)
		}
	}
	calm := map[string]jms.CommandClass{
		`awk -F: '{print $1}' /etc/passwd`:          jms.CommandClass_MODIFY,
		`awk -v x=1 'BEGIN{print x}'`:               jms.CommandClass_MODIFY,
		`awk --source '1' --source '2' /etc/passwd`: jms.CommandClass_MODIFY,
		`awk '{print $1}' /etc/passwd`:              jms.CommandClass_MODIFY,
		`awk -- '{print $1}' /etc/passwd`:           jms.CommandClass_MODIFY,
	}
	for cmd, want := range calm {
		if got := Classify(cmd); got != want {
			t.Errorf("Classify(%q) = %s, want %s", cmd, got, want)
		}
	}
}
