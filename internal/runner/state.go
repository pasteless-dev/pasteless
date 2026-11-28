// Package runner is the runner (design 2.1, 2.3, 6.2, 6.10, ADR 0012). It
// verifies requests, keeps the queues, makes reviews, verifies decisions, runs
// the approved commands and signs the status.
package runner

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// The files of a runner (ADR 0012), in its directory:
//
//	requests/N.json   the request, the ID and the requester
//	status/N.json     the sealed status, as it was sent
//	blobs/<hex>       a sealed output, named by its hash
const (
	maxStateFile = 1 << 20
)

// Entry is a request that the runner accepted.
type Entry struct {
	N         int
	ID        string
	Hash      protocol.Hash     // the hash of the request message
	Envelope  protocol.Envelope // the signed request
	Requester protocol.X25519ID // where the status goes
	Final     *protocol.Sealed  // the sealed final status, or nil while the request is open
}

type requestFile struct {
	ID        string            `json:"id"`
	Request   protocol.Hash     `json:"request"`
	Envelope  protocol.Envelope `json:"envelope"`
	Requester protocol.X25519ID `json:"requester"`
}

// State is what a runner keeps on disk between starts.
type State struct {
	dir  string
	env  string
	mu   sync.Mutex
	next int
	seq  int64 // the `seq` of the last history record
	byN  map[int]*Entry
	hash map[protocol.Hash]*Entry
	id   map[string]*Entry
}

// ErrDamaged is returned when a file of the state cannot be read. The runner
// does not start: it must not give an ID twice.
var ErrDamaged = errors.New("runner: the state is damaged")

// OpenState reads the state in the directory of a runner. env is the name of
// the environment: it is in each ID.
func OpenState(dir, env string) (*State, error) {
	s := &State{dir: dir, env: env, next: 1, byN: map[int]*Entry{}, hash: map[protocol.Hash]*Entry{},
		id: map[string]*Entry{}}
	for _, d := range []string{"requests", "status", "blobs"} {
		if err := store.MkdirPrivate(filepath.Join(dir, d)); err != nil {
			return nil, err
		}
	}
	names, err := os.ReadDir(filepath.Join(dir, "requests"))
	if err != nil {
		return nil, err
	}
	for _, de := range names {
		if err := s.load(de.Name()); err != nil {
			return nil, err
		}
	}
	for n := range s.byN {
		s.next = max(s.next, n+1)
	}
	if err := s.loadHistory(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *State) damaged(path string, err error) error {
	return fmt.Errorf("%w: %s: %v", ErrDamaged, path, err)
}

func (s *State) load(name string) error {
	path := filepath.Join(s.dir, "requests", name)
	num, ok := strings.CutSuffix(name, ".json")
	n, err := strconv.Atoi(num)
	if !ok || err != nil || n < 1 || strconv.Itoa(n) != num {
		return s.damaged(path, errors.New("unexpected file name"))
	}
	b, err := store.ReadSmall(path, maxStateFile)
	if err != nil {
		return s.damaged(path, err)
	}
	var rf requestFile
	if err := protocol.Decode(b, &rf); err != nil {
		return s.damaged(path, err)
	}
	h, err := rf.Envelope.Hash()
	if err != nil || h != rf.Request || rf.ID != fmt.Sprintf("%s:%d", s.env, n) {
		return s.damaged(path, errors.New("the request does not match its ID"))
	}
	if _, err := rf.Requester.PublicKey(); err != nil {
		return s.damaged(path, err)
	}
	e := &Entry{N: n, ID: rf.ID, Hash: h, Envelope: rf.Envelope, Requester: rf.Requester}
	spath := filepath.Join(s.dir, "status", name)
	switch sb, err := store.ReadSmall(spath, maxStateFile); {
	case err == nil:
		sealed, err := protocol.ReadSealed(sb)
		if err != nil {
			return s.damaged(spath, err)
		}
		e.Final = sealed
	case !errors.Is(err, fs.ErrNotExist):
		return s.damaged(spath, err)
	}
	s.byN[n], s.hash[h], s.id[e.ID] = e, e, e
	return nil
}

// ByHash returns the entry of a request that the runner has, for the same
// bytes (design 4.7: the same request gets the same ID).
func (s *State) ByHash(h protocol.Hash) (*Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.hash[h]
	return e, ok
}

// ByID returns the entry with this ID.
func (s *State) ByID(id string) (*Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.id[id]
	return e, ok
}

// Add gives the next ID to a request and writes it to disk. If the runner has
// the request already, it returns that entry and false.
func (s *State) Add(env protocol.Envelope, requester protocol.X25519ID) (*Entry, bool, error) {
	h, err := env.Hash()
	if err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.hash[h]; ok {
		return e, false, nil
	}
	n := s.next
	e := &Entry{N: n, ID: fmt.Sprintf("%s:%d", s.env, n), Hash: h, Envelope: env, Requester: requester}
	b, err := json.Marshal(requestFile{ID: e.ID, Request: h, Envelope: env, Requester: requester})
	if err != nil {
		return nil, false, err
	}
	if err := store.WriteAtomic(filepath.Join(s.dir, "requests", fmt.Sprintf("%d.json", n)), b); err != nil {
		return nil, false, err
	}
	s.next++
	s.byN[n], s.hash[h], s.id[e.ID] = e, e, e
	return e, true, nil
}

// SetFinal writes the final status of an entry. It does nothing if the entry
// has a final status already: the first one wins.
func (s *State) SetFinal(e *Entry, sealed *protocol.Sealed) (bool, error) {
	line, err := sealed.Line()
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.Final != nil {
		return false, nil
	}
	if err := store.WriteAtomic(filepath.Join(s.dir, "status", fmt.Sprintf("%d.json", e.N)), line); err != nil {
		return false, err
	}
	e.Final = sealed
	return true, nil
}

// Final returns the final status of an entry, or nil.
func (s *State) Final(e *Entry) *protocol.Sealed {
	s.mu.Lock()
	defer s.mu.Unlock()
	return e.Final
}

// Open returns the entries with no final status, in order.
func (s *State) Open() []*Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Entry
	for _, e := range s.byN {
		if e.Final == nil {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N < out[j].N })
	return out
}

// BlobHash returns the hash that names a sealed blob: the hash of its bytes
// after base64 decoding (ADR 0012).
func BlobHash(s *protocol.Sealed) (protocol.Hash, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(s.Sealed)
	if err != nil {
		return "", err
	}
	return protocol.HashBytes(raw), nil
}

func blobPath(dir string, h protocol.Hash) (string, error) {
	x, ok := strings.CutPrefix(string(h), "sha256:")
	if _, err := hex.DecodeString(x); !ok || err != nil || len(x) != 64 {
		return "", fmt.Errorf("runner: bad blob hash %q", string(h))
	}
	return filepath.Join(dir, "blobs", x), nil
}

// PutBlob keeps a sealed blob, and returns its hash.
func (s *State) PutBlob(b *protocol.Sealed) (protocol.Hash, error) {
	h, err := BlobHash(b)
	if err != nil {
		return "", err
	}
	line, err := b.Line()
	if err != nil {
		return "", err
	}
	path, err := blobPath(s.dir, h)
	if err != nil {
		return "", err
	}
	return h, store.WriteAtomic(path, line)
}

// Blob returns a sealed blob that the runner kept.
func (s *State) Blob(h protocol.Hash) (*protocol.Sealed, bool) {
	path, err := blobPath(s.dir, h)
	if err != nil {
		return nil, false
	}
	b, err := store.ReadSmall(path, maxStateFile)
	if err != nil {
		return nil, false
	}
	sealed, err := protocol.ReadSealed(b)
	if err != nil {
		return nil, false
	}
	if got, err := BlobHash(sealed); err != nil || got != h {
		return nil, false
	}
	return sealed, true
}
