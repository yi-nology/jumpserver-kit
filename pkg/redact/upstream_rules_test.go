package redact

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/oagentkit/guardx/logredact"
)

// The rule table Text() runs with is composed, not taken whole.
//
// ⚠️ The drop set is policy (see upstreamDropRules in redact.go). This test
// pins the table BOTH ways:
//   - every dropped name must still exist upstream (a rename/removal there
//     must not silently turn the drop set into a no-op);
//   - the kept set must equal Rules() − drop set (an upstream ADDITION lands
//     in the kept set and has to be re-judged here, not silently run).
//
// Two guards above it:
//   - upstream rules that switched to the hint style are dropped at build
//     time (their semantics live in unexported code); the kept set below is
//     the authority, so a hint conversion also screams here.
//   - applyRules is kit's own application loop (RedactWith/NewRedactor are
//     builtin+extra only — no subset entry point). The Guard branch is
//     pinned by the mailto exemption probe below.
func TestTheUpstreamRuleTableIsPinnedBothWays(t *testing.T) {
	names := make([]string, 0, len(logredact.Rules()))
	for _, r := range logredact.Rules() {
		names = append(names, r.Name)
	}

	for name := range upstreamDropRules {
		if !slices.Contains(names, name) {
			t.Errorf("a dropped rule name no longer exists upstream: %s — re-judge the policy, do not silently keep the hole", name)
		}
	}

	kept := make([]string, 0, len(names))
	for _, name := range names {
		if !upstreamDropRules[name] {
			kept = append(kept, name)
		}
	}
	sort.Strings(kept)
	want := []string{
		"url-embedded-credential",
		"bare-userinfo-credential",
		"auth-scheme-token",
		"jwt",
		"vendor-token-prefix",
		"long-hex-secret",
		"pem-private-key",
		"pem-private-key-truncated",
		"authorization-header-double-quoted",
		"authorization-header-single-quoted",
	}
	sort.Strings(want)
	if !slices.Equal(kept, want) {
		t.Errorf("the kept rule set drifted:\n kept: %v\n want: %v — an upstream addition/change needs a policy re-judge", kept, want)
	}

	// Guard branch of applyRules: the bare-userinfo rule's mailto exemption.
	// A Guard miss here means the kit-side application loop diverged from
	// upstream's applyRule semantics.
	if got := Text(`mail me at mailto:bob@example.com please`); strings.Contains(got, "****") {
		t.Errorf("the mailto exemption is gone — applyRules' Guard branch diverged from upstream: %s", got)
	}
}
