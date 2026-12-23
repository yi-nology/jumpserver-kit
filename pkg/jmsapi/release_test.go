package jmsapi

// Release parsing and release-aware capabilities.
//
// The measured strings come from the two live bastions this repository was
// checked against on 2026-12-23:
//
//	GET /api/v1/settings/public/open/  ->  {"INTERFACE": {"version": "v5.2.1-ce"}}
//	GET /api/v1/settings/public/open/  ->  {"INTERFACE": {"version": "v4.10.19-ce"}}
//
// and the 5.3.0 endpoints are from the upstream v5.3.0 source.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func mustRelease(t *testing.T, s string) Release {
	t.Helper()
	r, ok := ParseRelease(s)
	if !ok {
		t.Fatalf("ParseRelease(%q) failed", s)
	}
	return r
}

func TestParseRelease(t *testing.T) {
	cases := []struct {
		raw           string
		generation    Version
		maj, min, pat int
		edition       string
	}{
		{"v5.3.0-ce", VersionV5, 5, 3, 0, "ce"},
		{"v5.2.1-ce", VersionV5, 5, 2, 1, "ce"},
		{"v4.10.19-ce", VersionV4, 4, 10, 19, "ce"},
		{"4.10.20", VersionV4, 4, 10, 20, ""},
		{"V5.0.0-EE", VersionV5, 5, 0, 0, "ee"},
		{"v5.3", VersionV5, 5, 3, 0, ""},
	}
	for _, tc := range cases {
		r, ok := ParseRelease(tc.raw)
		if !ok {
			t.Errorf("ParseRelease(%q) failed", tc.raw)
			continue
		}
		if r.Generation != tc.generation || r.Major != tc.maj || r.Minor != tc.min || r.Patch != tc.pat {
			t.Errorf("ParseRelease(%q) = %+v, want %s %d.%d.%d", tc.raw, r, tc.generation, tc.maj, tc.min, tc.pat)
		}
		if r.Edition != tc.edition {
			t.Errorf("ParseRelease(%q) edition = %q, want %q", tc.raw, r.Edition, tc.edition)
		}
		if r.Raw != tc.raw {
			t.Errorf("ParseRelease(%q) Raw = %q", tc.raw, r.Raw)
		}
	}
	for _, bad := range []string{"", "v5", "v4", "v3.10.0", "v6.0.0", "v5.x.0", "v5.3.0.1", "latest", "2.0.0"} {
		if r, ok := ParseRelease(bad); ok {
			t.Errorf("ParseRelease(%q) = %+v, want failure", bad, r)
		}
	}
}

func TestReleaseAtLeastComparesNumerically(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"v5.3.0-ce", "v5.2.1-ce", true},
		{"v5.2.1-ce", "v5.3.0-ce", false},
		{"v5.3.0-ce", "v5.3.0", true},
		{"v5.10.0", "v5.3.0", true},
		{"v4.10.20", "v4.10.19-ce", true},
	}
	for _, tc := range cases {
		if got := mustRelease(t, tc.a).AtLeast(mustRelease(t, tc.b)); got != tc.want {
			t.Errorf("%s >= %s = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
	if !mustRelease(t, "v5.3.0-ee").SameRelease(mustRelease(t, "v5.3.0-ce")) {
		t.Error("SameRelease must ignore the edition suffix")
	}
}

func TestReleaseIsZero(t *testing.T) {
	if !(Release{}).IsZero() {
		t.Error("zero Release must report IsZero")
	}
	if mustRelease(t, "v5.3.0-ce").IsZero() {
		t.Error("a parsed release must not report IsZero")
	}
	// A failed parse returns the zero value, so callers can rely on IsZero
	// to mean "not established".
	rel, ok := ParseRelease("latest")
	if ok || !rel.IsZero() {
		t.Errorf("ParseRelease(latest) = %+v, %v; want zero + false", rel, ok)
	}
}

// The public settings endpoint is the FIRST probe: one unauthenticated GET
// and it carries the exact release (not just a generation).
func TestPublicSettingsDetectsTheExactReleaseInOneRequest(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    Version
	}{
		{"v5.3.0-ce", VersionV5},
		{"v5.2.1-ce", VersionV5},
		{"v4.10.19-ce", VersionV4},
	} {
		var hits int32
		var sawAuth atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1"+string(ResPublicOpen) {
				http.NotFound(w, r)
				return
			}
			hits++
			if r.Header.Get("Authorization") != "" {
				sawAuth.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"INTERFACE": map[string]any{"version": tc.version},
			})
		}))
		defer srv.Close()

		c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
		profile := c.Profile(context.Background())
		got, known := profile.Version()
		if !known || got != tc.want {
			t.Fatalf("%s: profile version = %q (known=%v), want %q", tc.version, got, known, tc.want)
		}
		rel, relKnown := profile.Release()
		if !relKnown || rel.Raw != tc.version {
			t.Fatalf("%s: profile release = %+v (known=%v), want raw %q", tc.version, rel, relKnown, tc.version)
		}
		if hits != 1 {
			t.Errorf("%s: public settings was asked %d times, want 1", tc.version, hits)
		}
		if sawAuth.Load() {
			t.Errorf("%s: the public probe carried an Authorization header; an invalid token would turn its 200 into a 401", tc.version)
		}
	}
}

// A public endpoint without a parseable version (CURRENT_VERSION unset) must
// fall back to the generation probe, not guess a release.
func TestPublicSettingsWithoutVersionFallsBackToTheGenerationProbe(t *testing.T) {
	var chat, missing int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1" + string(ResPublicOpen):
			_, _ = w.Write([]byte(`{"INTERFACE":{"version":""}}`))
		case "/api/v1" + string(ResChatAI):
			chat++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"nope"}`))
		case "/api/v1" + string(ResProbeMissing):
			missing++
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"nope"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	profile := c.Profile(context.Background())
	if v, ok := profile.Version(); !ok || v != VersionV5 {
		t.Fatalf("version = %q (known=%v), want v5", v, ok)
	}
	if rel, ok := profile.Release(); ok {
		t.Errorf("release = %+v (known), want unknown when only the generation probe answered", rel)
	}
	if chat == 0 || missing == 0 {
		t.Errorf("fallback probe did not ask both paths (chat=%d missing=%d)", chat, missing)
	}
}

// An unreachable / erroring public endpoint also falls back, and an
// unparseable version string does not become a release.
func TestPublicSettingsInvalidFallsBack(t *testing.T) {
	var publicHits, chatHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1" + string(ResPublicOpen):
			publicHits++
			_, _ = w.Write([]byte(`{"INTERFACE":{"version":"2.0.0"}}`))
		case "/api/v1" + string(ResChatAI):
			chatHits++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{}`))
		case "/api/v1" + string(ResProbeMissing):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	det, err := c.detect(context.Background())
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if det.version != VersionV5 || det.releaseKnown {
		t.Errorf("detection = %+v, want v5 with unknown release", det)
	}
	if publicHits != 1 || chatHits == 0 {
		t.Errorf("expected one public probe and fallback probes; public=%d chat=%d", publicHits, chatHits)
	}
}

// The difference list is release-aware: a bare v5 generation knows only the
// capabilities that exist from the first v5 release, and leaves 5.3-only
// capabilities UNKNOWN rather than guessing.
func TestCapabilitiesByRelease(t *testing.T) {
	p521 := profileOfRelease(mustRelease(t, "v5.2.1-ce"))
	p530 := profileOfRelease(mustRelease(t, "v5.3.0-ce"))
	p4 := profileOfRelease(mustRelease(t, "v4.10.19-ce"))
	p5gen := profileOf(VersionV5)

	cases := []struct {
		name    string
		profile Profile
		cap     Capability
		want    CapabilityState
	}{
		{"v5.2.1 delegation", p521, CapDelegation, CapabilityPresent},
		{"v5.2.1 agent audit", p521, CapAgentAudit, CapabilityAbsent},
		{"v5.2.1 agent clients", p521, CapAgentClients, CapabilityAbsent},
		{"v5.2.1 log category", p521, CapLogCategory, CapabilityAbsent},
		{"v5.2.1 security overview", p521, CapSecurityOverview, CapabilityAbsent},
		{"v5.2.1 user credentials", p521, CapUserCredentials, CapabilityAbsent},
		{"v5.3.0 delegation", p530, CapDelegation, CapabilityPresent},
		{"v5.3.0 agent audit", p530, CapAgentAudit, CapabilityPresent},
		{"v5.3.0 agent clients", p530, CapAgentClients, CapabilityPresent},
		{"v5.3.0 log category", p530, CapLogCategory, CapabilityPresent},
		{"v5.3.0 security overview", p530, CapSecurityOverview, CapabilityPresent},
		{"v5.3.0 user credentials", p530, CapUserCredentials, CapabilityPresent},
		{"v4 delegation", p4, CapDelegation, CapabilityAbsent},
		{"v4 agent audit", p4, CapAgentAudit, CapabilityAbsent},
		{"bare v5 delegation", p5gen, CapDelegation, CapabilityPresent},
		{"bare v5 agent audit", p5gen, CapAgentAudit, CapabilityUnknown},
		{"bare v5 log category", p5gen, CapLogCategory, CapabilityUnknown},
	}
	for _, tc := range cases {
		if got := tc.profile.State(tc.cap); got != tc.want {
			t.Errorf("%s: state = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Unknown must not silently become Present for a read tool that gates
	// on Present, while MayPresent (the credential-safety policy) still
	// treats unknown as presentable.
	if p5gen.Present(CapAgentAudit) {
		t.Error("a bare v5 profile must not claim the 5.3 Agent audit capability is Present")
	}
	if !p5gen.MayPresent(CapAgentAudit) {
		t.Error("unknown counts as presentable under MayPresent")
	}
}

// The report and its doctor row carry the concrete release when it is known,
// and a configured release that disagrees with the deployment is a warning
// whose advice is the EXACT detected release.
func TestVersionReportCarriesReleaseAndWarnsOnMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1"+string(ResPublicOpen) {
			_, _ = w.Write([]byte(`{"INTERFACE":{"version":"v5.2.1-ce"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// auto: the report says the exact detected release.
	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	rep := c.ReportVersion(context.Background())
	if !rep.DetectedReleaseKnown || rep.DetectedRelease.Raw != "v5.2.1-ce" {
		t.Fatalf("report release = %+v (known=%v), want v5.2.1-ce", rep.DetectedRelease, rep.DetectedReleaseKnown)
	}
	row := VersionRowFor(rep, c.State(context.Background(), CapDelegation), UnknownRefused)
	if !strings.Contains(row.Message, "v5.2.1-ce (detected)") {
		t.Errorf("doctor row = %q, want it to name the detected release", row.Message)
	}
	if row.Status.String() != "ok" {
		t.Errorf("status = %v, want ok", row.Status)
	}

	// configured exact release that disagrees: WARN, advice names the
	// detected release (not just the generation).
	c2 := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client(), Version: "v5.3.0"})
	// configure through the setting field the same way Options does.
	rep2 := c2.ReportVersion(context.Background())
	row2 := VersionRowFor(rep2, c2.State(context.Background(), CapDelegation), UnknownRefused)
	if row2.Status.String() != "warn" {
		t.Fatalf("mismatch row status = %v, want warn (message: %s)", row2.Status, row2.Message)
	}
	if !strings.Contains(row2.Message, "v5.3.0") || !strings.Contains(row2.Message, "v5.2.1-ce") {
		t.Errorf("mismatch message = %q, want both configured and detected releases", row2.Message)
	}
	if !strings.Contains(row2.Advice, "JUMPSERVER_VERSION=v5.2.1-ce") {
		t.Errorf("mismatch advice = %q, want the exact detected release", row2.Advice)
	}
	// The configured 5.3.0 profile claims the 5.3 capability (it was told
	// this is the release); the WARN above is what tells the operator it is
	// wrong about the deployment.
	if got := c2.State(context.Background(), CapAgentAudit); got != CapabilityPresent {
		t.Errorf("configured v5.3.0 agent audit state = %v, want present", got)
	}
}

func TestValidateVersionSetting(t *testing.T) {
	for _, ok := range []string{"", "auto", "v4", "v5", "v5.3.0", "v4.10.19-ce", "V5.3.0", "  v5.3.0  ", "\tV4.10.19-CE\n"} {
		if err := ValidateVersionSetting(ok); err != nil {
			t.Errorf("ValidateVersionSetting(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"v3", "v6.0.0", "latest", "v5.x", "v4.10.20-?"} {
		if err := ValidateVersionSetting(bad); err == nil {
			t.Errorf("ValidateVersionSetting(%q) accepted an invalid value", bad)
		}
	}
}

// Capabilities() lists every declaration in declaration order, with the
// three-valued state per profile, so reports do not need a second copy of
// the capability list.
func TestProfileCapabilitiesListsEveryDeclaredCapability(t *testing.T) {
	decls := CapabilityDeclarations()
	for _, tc := range []struct {
		name    string
		profile Profile
	}{
		{"v4", profileOfRelease(mustRelease(t, "v4.10.19-ce"))},
		{"v5.2.1", profileOfRelease(mustRelease(t, "v5.2.1-ce"))},
		{"v5.3.0", profileOfRelease(mustRelease(t, "v5.3.0-ce"))},
		{"unknown", unknownProfile()},
	} {
		got := tc.profile.Capabilities()
		if len(got) != len(decls) {
			t.Fatalf("%s: %d capabilities, want %d", tc.name, len(got), len(decls))
		}
		for i, st := range got {
			if st.Capability != decls[i].Capability || st.Const != decls[i].Const || st.Name != decls[i].Name || st.Since != decls[i].Since {
				t.Errorf("%s: capability[%d] = %+v, want %+v", tc.name, i, st, decls[i])
			}
			if st.State != tc.profile.State(st.Capability) {
				t.Errorf("%s: %s state = %v, want %v", tc.name, st.Capability, st.State, tc.profile.State(st.Capability))
			}
		}
	}
}

// The public-settings probe is the only probe when it answers: the fallback
// chat-ai comparison must not be sent at all.
func TestPublicSettingsAnswerDoesNotTouchTheFallbackProbe(t *testing.T) {
	var chatHits, missingHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1" + string(ResPublicOpen):
			_, _ = w.Write([]byte(`{"INTERFACE":{"version":"v5.2.1-ce"}}`))
		case "/api/v1" + string(ResChatAI):
			chatHits++
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/v1" + string(ResProbeMissing):
			missingHits++
			w.WriteHeader(http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	if _, err := c.detect(context.Background()); err != nil {
		t.Fatalf("detect: %v", err)
	}
	if chatHits != 0 || missingHits != 0 {
		t.Errorf("fallback probe ran despite a successful public probe (chat=%d missing=%d)", chatHits, missingHits)
	}
}

// A public endpoint that answers 404/500 (blocked by a proxy, or an older
// path) falls back to the generation probe rather than failing detection.
func TestPublicSettingsHTTPErrorFallsBack(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		var chatHits int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1" + string(ResPublicOpen):
				w.WriteHeader(code)
			case "/api/v1" + string(ResChatAI):
				chatHits++
				w.WriteHeader(http.StatusUnauthorized)
			case "/api/v1" + string(ResProbeMissing):
				w.WriteHeader(http.StatusNotFound)
			default:
				http.NotFound(w, r)
			}
		}))
		c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
		det, err := c.detect(context.Background())
		srv.Close()
		if err != nil {
			t.Fatalf("public %d: detect: %v", code, err)
		}
		if det.version != VersionV5 || det.releaseKnown {
			t.Errorf("public %d: detection = %+v, want v5 with unknown release", code, det)
		}
		if chatHits == 0 {
			t.Errorf("public %d: fallback chat-ai probe was not asked", code)
		}
	}
}

func TestCapabilitySinceDeclarationsAreWellFormed(t *testing.T) {
	for _, decl := range CapabilityDeclarations() {
		if decl.Since == "" {
			continue
		}
		if _, ok := ParseRelease(decl.Since); !ok {
			t.Errorf("capability %s has malformed Since %q", decl.Capability, decl.Since)
		}
	}
}
