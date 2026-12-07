package audit

// chain_test.go pins what the trail's hash chain promises: every line names
// the line before it, its own digest covers its contents, and verification
// says WHERE the first break is.
//
// ⚠️ The tests tamper with a REAL trail file, not with a Chain constructed
// in the test. A verifier that agrees with a hand-built chain but not with
// the writer's line format passes every unit test and verifies nothing.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/oagentkit/guardx/invoke"
	"github.com/oekit/pkg/auditchain"

	"github.com/yi-nology/jumpserver-kit/model/jms"
	"github.com/yi-nology/jumpserver-kit/pkg/reg"
)

func chainRecord(name string) reg.Record {
	return reg.Record{Gate: invoke.Record{
		Call:    invoke.Call{Name: name, Server: "jumpserver-exec"},
		Allowed: true,
	}}
}

// trailLines reads a file as lines, without the trailing newlines.
func trailLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

// oneTrailFile finds this process's trail file in dir.
func oneTrailFile(t *testing.T, dir string) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "audit-*.jsonl"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(paths) != 1 {
		t.Fatalf("found %d trail files, want 1: %v", len(paths), paths)
	}
	return paths[0]
}

func writeTrailLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestEveryTrailLineCarriesTheChain(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	trail := Trail(Options{Service: "jumpserver-exec", Dir: dir})
	for range 3 {
		trail(chainRecord("jmsx_exec"))
	}

	check, err := VerifyFile(oneTrailFile(t, dir))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !check.OK {
		t.Fatalf("a freshly written trail does not verify: line %d: %s",
			check.FirstBrokenLine, check.Reason)
	}
	if check.Lines != 3 || check.Chained != 3 {
		t.Fatalf("verified %d of %d lines, want 3 of 3", check.Chained, check.Lines)
	}
	if check.Unchained {
		t.Fatal("a chained file was reported as unchained")
	}
}

func TestAnEditedLineBreaksTheChainAtThatLine(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	trail := Trail(Options{Service: "jumpserver-exec", Dir: dir})
	for _, name := range []string{"jmsx_exec", "jmsx_get_file", "jmsx_put_file"} {
		trail(chainRecord(name))
	}
	path := oneTrailFile(t, dir)
	lines := trailLines(t, path)
	// An edit in the middle: the tool name is changed, and its hash is
	// left as it was.
	lines[1] = strings.Replace(lines[1], `"jmsx_get_file"`, `"jmsx_exec"`, 1)
	writeTrailLines(t, path, lines)

	check, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if check.OK {
		t.Fatal("a line whose contents were edited verified as intact")
	}
	if check.FirstBrokenLine != 2 {
		t.Fatalf("the break was reported at line %d, want 2", check.FirstBrokenLine)
	}
	if check.Reason != "the line's hash does not match its contents" {
		t.Fatalf("the break was reported as %q", check.Reason)
	}
}

func TestARemovedLineBreaksTheChainAtTheNextOne(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	trail := Trail(Options{Service: "jumpserver-exec", Dir: dir})
	for range 3 {
		trail(chainRecord("jmsx_exec"))
	}
	path := oneTrailFile(t, dir)
	lines := trailLines(t, path)
	// Drop the middle line: the third line still names the hash of the
	// line that is no longer there.
	writeTrailLines(t, path, []string{lines[0], lines[2]})

	check, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if check.OK {
		t.Fatal("a trail with a line removed verified as intact")
	}
	if check.FirstBrokenLine != 2 {
		t.Fatalf("the break was reported at line %d, want 2", check.FirstBrokenLine)
	}
	if check.Reason != "the line does not name the hash of the line before it" {
		t.Fatalf("the break was reported as %q", check.Reason)
	}
}

// A file written before the chain existed is not a broken chain: it is a
// file with nothing to verify. Reporting it as broken would make every
// upgrade look like tampering.
func TestAnOldUnchainedTrailIsNotABrokenChain(t *testing.T) {
	dir := t.TempDir()
	line := `{"ts":"2026-10-29T01:00:00.000000000+08:00","service":"jumpserver-exec","tool":"jmsx_exec","allowed":true}`
	path := filepath.Join(dir, "audit-20261029-123-99999999.jsonl")
	writeTrailLines(t, path, []string{line, line})

	check, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !check.OK {
		t.Fatalf("an unchained trail was reported as broken: %s", check.Reason)
	}
	if !check.Unchained {
		t.Fatal("an unchained trail was not reported as unchained")
	}
	if check.Chained != 0 || check.Lines != 2 {
		t.Fatalf("counted %d chained of %d lines, want 0 of 2", check.Chained, check.Lines)
	}
}

// A file that mixes the two forms is broken: one process writes one file,
// so a mixed file is two writers or an edit.
func TestAFileThatMixesChainedAndUnchainedLinesIsBroken(t *testing.T) {
	dir := t.TempDir()
	legacy := Entry{
		Ts:      "2026-10-29T01:00:00.000000000+08:00",
		Service: "jumpserver-exec",
		Tool:    "jmsx_exec",
		Allowed: true,
	}
	legacyLine, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	chained := Entry{
		Ts:       "2026-10-29T01:00:01.000000000+08:00",
		Service:  "jumpserver-exec",
		Tool:     "jmsx_exec",
		Allowed:  true,
		PrevHash: auditchain.GenesisHash,
	}
	chained.Hash, err = chainDigest(chained)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	chainedLine, err := json.Marshal(chained)
	if err != nil {
		t.Fatalf("marshal chained: %v", err)
	}
	path := filepath.Join(dir, "audit-20261029-123-88888888.jsonl")
	writeTrailLines(t, path, []string{string(legacyLine), string(chainedLine)})

	check, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if check.OK {
		t.Fatal("a file that mixes chained and unchained lines verified as intact")
	}
	if check.FirstBrokenLine != 2 {
		t.Fatalf("the break was reported at line %d, want 2", check.FirstBrokenLine)
	}
}

// A rotation starts a new file, and the new file starts a new chain. The
// archived generation keeps its own complete chain.
func TestEachRotatedGenerationIsACompleteChain(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	trail := openTrail(Options{Service: "jumpserver-exec", Dir: dir})
	if trail == nil {
		t.Fatal("the trail file did not open")
	}
	defer func() {
		if trail.f != nil {
			_ = trail.f.Close()
		}
	}()
	trail.max = MaxTrailBytes
	trail.write(chainRecord("jmsx_exec"))
	if !trail.rotate() {
		t.Fatal("the rotation failed")
	}
	trail.write(chainRecord("jmsx_get_file"))

	checks, err := VerifyDir(dir)
	if err != nil {
		t.Fatalf("verify dir: %v", err)
	}
	if len(checks) != 2 {
		t.Fatalf("verified %d files, want 2 (the archived generation and the live one)", len(checks))
	}
	for _, check := range checks {
		if !check.OK {
			t.Fatalf("%s: line %d: %s", check.File, check.FirstBrokenLine, check.Reason)
		}
		if check.Chained != 1 {
			t.Fatalf("%s: %d chained lines, want 1 (each generation is its own chain)",
				check.File, check.Chained)
		}
	}
}

// A file next to the trail that is not the trail is not verified either.
func TestAForeignFileIsNotVerifiedAsATrail(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	trail := Trail(Options{Service: "jumpserver-exec", Dir: dir})
	trail(chainRecord("jmsx_exec"))
	foreign := filepath.Join(dir, "audit-20261029-123-99999999.jsonl.bak")
	if err := os.WriteFile(foreign, []byte("not a trail\n"), 0o600); err != nil {
		t.Fatalf("write foreign: %v", err)
	}

	checks, err := VerifyDir(dir)
	if err != nil {
		t.Fatalf("verify dir: %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("verified %d files, want 1 (the foreign file is not the trail)", len(checks))
	}
}

// The doctor is where an operator asks "is the trail healthy". A trail that
// was EDITED must not answer "ok".
func TestTheDoctorReportsATamperedTrail(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	trail := Trail(Options{Service: "jumpserver-exec", Dir: dir})
	trail(chainRecord("jmsx_exec"))
	trail(chainRecord("jmsx_get_file"))
	path := oneTrailFile(t, dir)
	lines := trailLines(t, path)
	lines[1] = strings.Replace(lines[1], `"jmsx_get_file"`, `"jmsx_put_file"`, 1)
	writeTrailLines(t, path, lines)

	status, reason, detail := CheckTrail(dir)
	if status != jms.Status_fail {
		t.Fatalf("a tampered trail was reported as %s: %s", status, detail)
	}
	if reason != ReasonBrokenChain {
		t.Fatalf("the reason is %q, want %q", reason, ReasonBrokenChain)
	}
	if !strings.Contains(detail, "breaks at line 2") {
		t.Fatalf("the detail does not name the break: %s", detail)
	}
}

// An old file with no chain is not an alarm: there is nothing to check.
func TestTheDoctorAcceptsAnUnchainedTrail(t *testing.T) {
	dir := t.TempDir()
	line := `{"ts":"2026-10-29T01:00:00.000000000+08:00","service":"jumpserver-exec","tool":"jmsx_exec","allowed":true}`
	path := filepath.Join(dir, "audit-20261029-123-99999999.jsonl")
	writeTrailLines(t, path, []string{line})

	status, reason, detail := CheckTrail(dir)
	if status != jms.Status_ok {
		t.Fatalf("an unchained trail was reported as %s (%s): %s", status, reason, detail)
	}
	if strings.Contains(detail, "hash chain") {
		t.Fatalf("an unchained trail claims a verified chain: %s", detail)
	}
}

// The doctor reads at most the budget, newest files first, and says how
// many files it did not read. Silence about an unread file would be a
// passing check that checked nothing.
func TestTheDoctorStaysInsideTheReadBudget(t *testing.T) {
	quiet(t)
	old := verifyBudget
	verifyBudget = 16
	defer func() { verifyBudget = old }()

	dir := useTempTrail(t)
	Trail(Options{Service: "jumpserver-exec", Dir: dir})(chainRecord("jmsx_exec"))

	status, reason, detail := CheckTrail(dir)
	if status != jms.Status_warn || reason != ReasonBudget {
		t.Fatalf("a file over the read budget was reported as %s/%q, want warn/%q: %s",
			status, reason, ReasonBudget, detail)
	}
	if !strings.Contains(detail, "not verified") {
		t.Fatalf("the detail hides that the file was not read: %s", detail)
	}
}

// A failed FIRST open (or a failed rotation reopen) leaves t.f nil. The
// next write must be able to recover without calling Close on that nil.
func TestReopenAfterAFailedOpenDoesNotPanic(t *testing.T) {
	quiet(t)
	dir := t.TempDir()
	tr := &trailFile{
		path:   filepath.Join(dir, "audit-20261207-123-aaaaaaaa.jsonl"),
		max:    MaxTrailBytes,
		opened: true,
	}
	tr.reopenIfGone()
	if tr.f == nil {
		t.Fatal("the file was not reopened")
	}
	if err := tr.f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// A final line without a newline is a write in progress only while the
// file is fresh. A file quiet for longer than the reader's grace belongs to
// a dead process: its half line is a break, not an unfinished write.
func TestAHalfWrittenLastLineIsForgivenOnlyWhileTheFileIsFresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-20261207-123-bbbbbbbb.jsonl")
	line := `{"ts":"2026-12-07T00:00:00+08:00","service":"jumpserver-exec","tool":"jmsx_exec","allowed":true}`
	writeTrailLines(t, path, []string{line})
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := f.WriteString(`{"ts":"2026-12-07T00:00:01+08:00"`); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	check, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !check.OK {
		t.Fatalf("a fresh half line was reported as a break: line %d: %s",
			check.FirstBrokenLine, check.Reason)
	}

	old := time.Now().Add(-2 * halfWrittenGrace)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	check, err = VerifyFile(path)
	if err != nil {
		t.Fatalf("verify stale: %v", err)
	}
	if check.OK {
		t.Fatal("a stale half line was forgiven forever")
	}
	if check.FirstBrokenLine != 2 || check.Reason != "line is not valid JSON" {
		t.Fatalf("the break is line %d %q, want line 2 %q",
			check.FirstBrokenLine, check.Reason, "line is not valid JSON")
	}
}

// A failed rotation stops the writer BEFORE the file passes the cap, so the
// size check cannot see it. The marker is the doctor's only signal.
func TestAFailedRotationLeavesAMarkerTheDoctorSees(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	tr := &trailFile{path: filepath.Join(dir, "audit-20261207-123-cccccccc.jsonl")}
	tr.markStopped("rename failed: disk full")

	markers := stoppedMarkers(dir)
	if len(markers) != 1 {
		t.Fatalf("found %d stop markers, want 1", len(markers))
	}
	status, reason, detail := CheckTrail(dir)
	if status != jms.Status_warn || reason != ReasonStopped {
		t.Fatalf("the doctor says %s/%q, want warn/%q: %s", status, reason, ReasonStopped, detail)
	}
	if !strings.Contains(detail, "rotation failed") {
		t.Fatalf("the detail does not say what happened: %s", detail)
	}
}

// A marker ages out with the trail files: it is evidence, not a permanent
// resident of the directory.
func TestAnOldStopMarkerIsPrunedWithTheTrail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-20261207-123-dddddddd.jsonl")
	tr := &trailFile{path: path}
	tr.markStopped("rename failed: disk full")
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path+trailStoppedSuffix, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	pruneTrail(dir, 1, func(int) AliveState { return AliveDead })
	if _, err := os.Stat(path + trailStoppedSuffix); !os.IsNotExist(err) {
		t.Fatalf("the old stop marker was not pruned: %v", err)
	}
}

// A trail whose text contains an ill-formed byte must still verify: the
// writer normalizes to valid UTF-8 before it hashes and writes.
func TestAnInvalidUTF8ErrorStillVerifies(t *testing.T) {
	quiet(t)
	dir := useTempTrail(t)
	rec := chainRecord("jmsx_exec")
	rec.ToolError = "boom " + string([]byte{0xff, 0xfe})
	Trail(Options{Service: "jumpserver-exec", Dir: dir})(rec)

	path := oneTrailFile(t, dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !utf8.Valid(raw) {
		t.Fatal("the trail file carries an ill-formed byte: normalization did not reach the file")
	}
	check, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !check.OK {
		t.Fatalf("a line with an invalid byte does not verify: line %d: %s",
			check.FirstBrokenLine, check.Reason)
	}
}
