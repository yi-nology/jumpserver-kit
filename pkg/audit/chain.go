package audit

// chain.go is the verification half of the trail's hash chain.
//
// file.go stamps every line with the hash of the line before it and its own
// digest. This file walks a trail back and says whether the chain holds.
// That is what turns "the trail is a JSONL file" into "the trail is
// evidence": a line that was edited, removed or inserted leaves a mark.
//
// ⚠️ The chain is not a signature. Someone who can rewrite the whole file
// can recompute the whole chain. It detects edits by anyone who could not
// rewrite every line — the threat a local 0600 trail actually faces.
// Append-only storage or shipping the trail off-host is what defends
// against a full rewrite; no local checksum can.

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/oekit/pkg/auditchain"

	"github.com/yi-nology/jumpserver-kit/pkg/fspath"
)

// verifyBudget is how many bytes CheckTrail will read across trail files in
// one doctor run.
//
// It is a var so a test can lower it; 64 MiB is enough for the recent files
// an operator actually asks about, and small enough that a directory full
// of 32 MiB generations does not turn the doctor into a disk scan.
var verifyBudget int64 = 64 << 20

// chainDigest is the hash of one line's canonical form.
//
// ⚠️ The canonical form is the JSON encoding of the Entry with Hash
// CLEARED. Writers and verifiers both come through here, so there is one
// definition of what is hashed — a second definition would make every line
// fail to verify after the first divergence.
func chainDigest(e Entry) (string, error) {
	normalizeEntry(&e)
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	return auditchain.Hash(string(b)), nil
}

// normalizeEntry makes every string in the entry valid UTF-8.
//
// ⚠️ This is not cosmetic. encoding/json's treatment of an INVALID byte is
// not a stable contract across Go versions: some encode it as the six-byte
// `\ufffd` escape, others as the raw U+FFFD bytes. A hash computed over one
// form does not verify against the other — and a trail outlives the binary
// that wrote it, so the canonical form must not depend on which form the
// encoder chose. Valid UTF-8 has one form, so it is the one we write.
func normalizeEntry(e *Entry) {
	e.Ts = validUTF8(e.Ts)
	e.Service = validUTF8(e.Service)
	e.Tool = validUTF8(e.Tool)
	e.Client = validUTF8(e.Client)
	e.Args = validUTF8(e.Args)
	e.Refused = validUTF8(e.Refused)
	e.Error = validUTF8(e.Error)
	e.Delivery = validUTF8(e.Delivery)
	e.PrevHash = validUTF8(e.PrevHash)
	e.Hash = validUTF8(e.Hash)
	for i := range e.Stages {
		e.Stages[i].Stage = validUTF8(e.Stages[i].Stage)
		e.Stages[i].Reason = validUTF8(e.Stages[i].Reason)
	}
}

// validUTF8 replaces every ill-formed byte with U+FFFD.
//
// The replacement is the one encoding/json itself uses for an invalid
// byte, so this is what the line would have carried anyway — it just
// carries it in a single, valid form.
func validUTF8(s string) string {
	return strings.ToValidUTF8(s, "\uFFFD")
}

// ChainCheck is what walking one trail file found.
type ChainCheck struct {
	// File is the path that was walked.
	File string
	// Lines is how many parsable lines the file holds.
	Lines int
	// Chained is how many of them carry a hash.
	//
	// Zero means the file predates the chain: nothing was verified, and
	// that is a fact about the file's age, not a failure. See Unchained.
	Chained int
	// Unchained says the file has lines but none of them carry a hash.
	Unchained bool
	// OK says the chain is intact (or there was no chain to check).
	OK bool
	// FirstBrokenLine is the 1-based line number of the first break, or 0.
	FirstBrokenLine int
	// Reason is why the chain broke.
	Reason string
}

// VerifyFile walks one trail file and checks its hash chain.
//
// A line without a hash is accepted only while NO line with a hash has been
// seen: that is an old file, written before the chain existed. A file that
// mixes the two is broken — a process writes one file, so a mixed file is
// two writers or an edit.
//
// A final line that is not valid JSON and has no newline is treated as a
// line still being written **while the file is fresh** (the same grace the
// reader uses). A file that has been quiet for longer than halfWrittenGrace
// belongs to a dead process: its half line is a break, not a write in
// progress, and it must not pass verification forever.
func VerifyFile(path string) (ChainCheck, error) {
	f, err := os.Open(path)
	if err != nil {
		return ChainCheck{File: path}, err
	}
	defer f.Close()
	staleHalfLine := false
	if info, err := f.Stat(); err == nil {
		staleHalfLine = time.Since(info.ModTime()) > halfWrittenGrace
	}
	return verifyStream(path, f, staleHalfLine)
}

// VerifyDir walks every trail file in dir (including rotated generations).
//
// Files that the trail's own name shape does not recognise are ignored: a
// backup or an operator's note next to the trail is not the trail.
func VerifyDir(dir string) ([]ChainCheck, error) {
	paths, err := filepath.Glob(filepath.Join(fspath.ExpandHome(dir), trailGlob))
	if err != nil {
		return nil, err
	}
	var out []ChainCheck
	for _, path := range paths {
		if !trailFileName.MatchString(filepath.Base(path)) {
			continue
		}
		check, err := VerifyFile(path)
		if err != nil {
			return out, err
		}
		out = append(out, check)
	}
	return out, nil
}

// verifyTrailDirBounded verifies the newest trail files first, until the
// byte budget is spent. It returns the checks it made and how many files
// were left unread because the budget ran out.
//
// ⚠️ Newest first: the files an operator is most likely to ask about are
// the recent ones — and a full scan of a directory holding hundreds of
// 32 MiB generations is not something a doctor should do on every run.
func verifyTrailDirBounded(dir string, budget int64) ([]ChainCheck, int, error) {
	paths, err := filepath.Glob(filepath.Join(fspath.ExpandHome(dir), trailGlob))
	if err != nil {
		return nil, 0, err
	}
	type trailAt struct {
		path string
		size int64
		mod  time.Time
	}
	var files []trailAt
	for _, path := range paths {
		if !trailFileName.MatchString(filepath.Base(path)) {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		files = append(files, trailAt{path: path, size: info.Size(), mod: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })

	var out []ChainCheck
	skipped := 0
	for _, f := range files {
		if f.size > budget {
			skipped++
			continue
		}
		budget -= f.size
		check, err := VerifyFile(f.path)
		if err != nil {
			return out, skipped, err
		}
		out = append(out, check)
	}
	return out, skipped, nil
}

func verifyStream(path string, src io.Reader, staleHalfLine bool) (ChainCheck, error) {
	res := ChainCheck{File: path, OK: true}
	r := bufio.NewReaderSize(src, maxTrailLine+1)
	prevHash := ""
	legacy := 0
	lineNo := 0
	for {
		line, rerr := r.ReadSlice('\n')
		// Count PHYSICAL lines: a blank line is still a line in the file,
		// and a reported "line 7" must be the line sed -n '7p' shows.
		lineNo++
		if rerr == bufio.ErrBufferFull {
			// A line longer than the verifier accepts cannot be hashed
			// back. Skip the rest of it so the next line is still in
			// reach, and say the file is broken rather than pretending
			// the line was not there.
			for rerr == bufio.ErrBufferFull {
				_, rerr = r.ReadSlice('\n')
			}
			res.OK = false
			res.FirstBrokenLine = lineNo
			res.Reason = "line is too long to verify"
			return res, nil
		}
		complete := rerr == nil
		text := strings.TrimSpace(string(line))
		if text != "" {
			var e Entry
			if json.Unmarshal([]byte(text), &e) != nil {
				// The last line of a LIVE file may be half written: no
				// newline yet. It is unfinished, not broken — but only
				// while the file is fresh. A quiet file's half line is
				// what a crash (or a truncation) leaves behind.
				if !complete && errors.Is(rerr, io.EOF) && !staleHalfLine {
					return res, nil
				}
				res.OK = false
				res.FirstBrokenLine = lineNo
				res.Reason = "line is not valid JSON"
				return res, nil
			}
			res.Lines++
			if e.Hash == "" {
				if res.Chained > 0 {
					res.OK = false
					res.FirstBrokenLine = lineNo
					res.Reason = "chained lines are followed by an unchained line"
					return res, nil
				}
				legacy++
			} else {
				res.Chained++
				if res.Chained == 1 {
					if legacy > 0 {
						res.OK = false
						res.FirstBrokenLine = lineNo
						res.Reason = "a file mixes unchained and chained lines"
						return res, nil
					}
					if e.PrevHash != auditchain.GenesisHash {
						res.OK = false
						res.FirstBrokenLine = lineNo
						res.Reason = "the first chained line does not start at the genesis anchor"
						return res, nil
					}
				} else if e.PrevHash != prevHash {
					res.OK = false
					res.FirstBrokenLine = lineNo
					res.Reason = "the line does not name the hash of the line before it"
					return res, nil
				}
				want, err := chainDigest(e)
				if err != nil {
					return res, err
				}
				if e.Hash != want {
					res.OK = false
					res.FirstBrokenLine = lineNo
					res.Reason = "the line's hash does not match its contents"
					return res, nil
				}
				prevHash = e.Hash
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return res, rerr
		}
	}
	res.Unchained = res.Lines > 0 && res.Chained == 0
	return res, nil
}
