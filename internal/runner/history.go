package runner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// The history of a runner is the file history.jsonl: one signed record in
// each line, in the order of `seq` (design 4.7, 6.9, ADR 0012). The runner
// does not send the records yet.

func (s *State) historyPath() string { return filepath.Join(s.dir, "history.jsonl") }

// scanHistory reads the records, calling fn for each one.
func (s *State) scanHistory(fn func(env protocol.Envelope, rec protocol.Record) error) error {
	f, err := os.Open(s.historyPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64<<10)
	var want int64 = 1
	for {
		line, err := protocol.ReadLine(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return s.damaged(s.historyPath(), err)
		}
		var env protocol.Envelope
		if err := protocol.Decode(line, &env); err != nil {
			return s.damaged(s.historyPath(), err)
		}
		payload, err := env.Bytes()
		if err != nil || env.PayloadType != protocol.TypeRecord {
			return s.damaged(s.historyPath(), errors.New("not a record"))
		}
		var rec protocol.Record
		if err := protocol.Unmarshal(payload, &rec); err != nil {
			return s.damaged(s.historyPath(), err)
		}
		if rec.Seq != want {
			return s.damaged(s.historyPath(), fmt.Errorf("the record %d follows the record %d", rec.Seq, want-1))
		}
		want++
		if err := fn(env, rec); err != nil {
			return err
		}
	}
}

// loadHistory finds the last `seq`. It runs when the state opens.
func (s *State) loadHistory() error {
	s.seq = 0
	return s.scanHistory(func(_ protocol.Envelope, rec protocol.Record) error {
		s.seq = rec.Seq
		return nil
	})
}

// LastSeq is the `seq` of the last record, or 0.
func (s *State) LastSeq() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq
}

// AppendRecord gives the next `seq` to make a record, and writes it. mk must
// return the signed record with this `seq`.
func (s *State) AppendRecord(mk func(seq int64) (protocol.Envelope, error)) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq := s.seq + 1
	env, err := mk(seq)
	if err != nil {
		return 0, err
	}
	line, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	var buf bytes.Buffer
	buf.Write(line)
	buf.WriteByte('\n')
	f, err := os.OpenFile(s.historyPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	_, werr := f.Write(buf.Bytes())
	if serr := f.Sync(); werr == nil {
		werr = serr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return 0, werr
	}
	s.seq = seq
	return seq, nil
}

// RecordsAfter returns the records with a `seq` above after.
func (s *State) RecordsAfter(after int64) ([]protocol.Record, error) {
	var out []protocol.Record
	err := s.scanHistory(func(_ protocol.Envelope, rec protocol.Record) error {
		if rec.Seq > after {
			out = append(out, rec)
		}
		return nil
	})
	return out, err
}
