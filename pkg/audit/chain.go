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
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	return auditchain.Hash(string(b)), nil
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
// line still being written (the same rule the reader uses), not as a break.
func VerifyFile(path string) (ChainCheck, error) {
	f, err := os.Open(path)
	if err != nil {
		return ChainCheck{File: path}, err
	}
	defer f.Close()
	return verifyStream(path, f)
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

func verifyStream(path string, src io.Reader) (ChainCheck, error) {
	res := ChainCheck{File: path, OK: true}
	r := bufio.NewReaderSize(src, maxTrailLine+1)
	prevHash := ""
	legacy := 0
	lineNo := 0
	for {
		line, rerr := r.ReadSlice('\n')
		if rerr == bufio.ErrBufferFull {
			// A line longer than the verifier accepts cannot be hashed
			// back. Skip the rest of it so the next line is still in
			// reach, and say the file is broken rather than pretending
			// the line was not there.
			for rerr == bufio.ErrBufferFull {
				_, rerr = r.ReadSlice('\n')
			}
			res.OK = false
			res.FirstBrokenLine = lineNo + 1
			res.Reason = "line is too long to verify"
			return res, nil
		}
		complete := rerr == nil
		text := strings.TrimSpace(string(line))
		if text != "" {
			lineNo++
			var e Entry
			if json.Unmarshal([]byte(text), &e) != nil {
				// The last line of a live file may be half written:
				// no newline yet. It is unfinished, not broken.
				if !complete && errors.Is(rerr, io.EOF) {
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
