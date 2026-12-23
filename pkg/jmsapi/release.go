package jmsapi

// Release is a CONCRETE JumpServer release, as the deployment reports it.
//
// A Version (v4 / v5) says which generation a deployment belongs to. A
// Release says exactly which release it is — "v5.2.1-ce", "v4.10.19-ce" —
// and that is what a capability list needs when the difference between two
// releases of the SAME generation matters (JumpServer 5.3.0 added the
// Agent / MCP audit API; 5.2.1 does not have it).
//
// Why parse at all: the deployment answers INTERFACE.version from
// /api/v1/settings/public/open/ with a build/vendor string (the live v5
// bastion answers "v5.2.1-ce", the live v4 bastion "v4.10.19-ce"). The
// string is set by the installer (CURRENT_VERSION), so it can be empty or
// carry an edition suffix. A Release is only built from a value that has a
// real major.minor[.patch] shape whose major is 4 or 5; anything else is
// "not a release I can compare", and the caller falls back to the
// generation probe.
//
// The edition ("ce" / "ee" / "") is kept for reporting. It does NOT decide
// capabilities: an Enterprise feature that this repository can reach is
// gated by the capability API, not by the edition suffix.

import (
	"strconv"
	"strings"
)

// Release is a parsed JumpServer release.
type Release struct {
	// Raw is the string as the deployment or the operator wrote it
	// ("v5.2.1-ce"). It is what reports show.
	Raw string

	// Generation is the generation the major number belongs to.
	Generation Version

	Major int
	Minor int
	Patch int

	// Edition is the suffix after '-' or '+' ("ce", "ee"), lower-cased.
	// Empty when the release string carries no suffix.
	Edition string
}

// ParseRelease parses a release string such as "v5.3.0", "v5.2.1-ce" or
// "4.10.19". It accepts an optional leading v/V and an optional edition
// suffix. A string without a minor number (for example just "v5") is NOT a
// release — it names a generation, not a release.
func ParseRelease(raw string) (Release, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Release{}, false
	}
	original := s
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")

	edition := ""
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		edition = strings.ToLower(strings.TrimSpace(s[i+1:]))
		if edition == "" || !isEdition(edition) {
			return Release{}, false
		}
		s = s[:i]
	}

	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Release{}, false
	}
	var nums [3]int
	for i, p := range parts {
		if p == "" {
			return Release{}, false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return Release{}, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return Release{}, false
		}
		nums[i] = n
	}

	var generation Version
	switch nums[0] {
	case 4:
		generation = VersionV4
	case 5:
		generation = VersionV5
	default:
		// Only the two generations this repository knows how to talk to.
		// An unknown major is not guessed into v4/v5.
		return Release{}, false
	}

	return Release{
		Raw:        original,
		Generation: generation,
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Edition:    edition,
	}, true
}

// AtLeast reports whether r is the same or a newer release than min.
//
// The comparison is numeric (5.10.0 > 5.3.0); string comparison would get
// that wrong. Edition is ignored: a capability is about the release, not
// the edition suffix.
func (r Release) AtLeast(min Release) bool {
	if r.Major != min.Major {
		return r.Major > min.Major
	}
	if r.Minor != min.Minor {
		return r.Minor > min.Minor
	}
	return r.Patch >= min.Patch
}

// SameRelease reports whether two releases have the same numeric version,
// ignoring the edition suffix and raw spelling.
func (r Release) SameRelease(other Release) bool {
	return r.Major == other.Major && r.Minor == other.Minor && r.Patch == other.Patch
}

// IsZero reports whether the release carries no parsed version. It lets a
// caller tell "no release established" from "a release whose string happens
// to be empty" without comparing against a zero struct.
func (r Release) IsZero() bool {
	return r.Generation == "" && r.Major == 0 && r.Minor == 0 && r.Patch == 0
}

// String renders the release for a human: the raw value when it was parsed
// from one, the canonical vX.Y.Z form otherwise.
func (r Release) String() string {
	if r.Raw != "" {
		return r.Raw
	}
	if r.Generation == "" && r.Major == 0 {
		return ""
	}
	return "v" + strconv.Itoa(r.Major) + "." + strconv.Itoa(r.Minor) + "." + strconv.Itoa(r.Patch)
}

// isEdition reports whether a suffix looks like an edition/build tag
// ("ce", "ee", "lts"): letters and digits only.
func isEdition(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}
