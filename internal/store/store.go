// Package store keeps the keys and the state of Pasteless on disk (ADR 0010):
// the data directory, key files, atomic writes, locks, and the files of the
// keyrings and policies.
package store

import (
	"crypto"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// ---- where things are ----

// DataDir returns the data directory: the flag, then PASTELESS_DATA_DIR,
// then $STATE_DIRECTORY (systemd), then $XDG_DATA_HOME/pasteless, then
// ~/.local/share/pasteless.
func DataDir(flagValue string) (string, error) {
	if flagValue != "" {
		return filepath.Clean(flagValue), nil
	}
	if v := os.Getenv("PASTELESS_DATA_DIR"); v != "" {
		return filepath.Clean(v), nil
	}
	if v := os.Getenv("STATE_DIRECTORY"); v != "" {
		// systemd can list several directories, separated by ":".
		return filepath.Clean(strings.SplitN(v, ":", 2)[0]), nil
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, "pasteless"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("store: no home directory: use --data-dir")
	}
	return filepath.Join(home, ".local", "share", "pasteless"), nil
}

// RequesterDir returns the directory of the key of a requester:
// PASTELESS_REQUESTER_DIR, then $XDG_CONFIG_HOME/couldyou, then
// ~/.config/couldyou (ADR 0010, ADR 0012).
func RequesterDir() (string, error) {
	if v := os.Getenv("PASTELESS_REQUESTER_DIR"); v != "" {
		return filepath.Clean(v), nil
	}
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		return filepath.Join(v, "couldyou"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("store: no home directory")
	}
	return filepath.Join(home, ".config", "couldyou"), nil
}

// ---- permissions ----

// checkOwner refuses a path that another user owns.
func checkOwner(path string, fi fs.FileInfo) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("store: %s is owned by another user", path)
	}
	return nil
}

// CheckDir refuses a directory that another user owns, or that has more
// permission bits than 0700 (ADR 0010). It does not change anything.
func CheckDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("store: %s is not a directory", path)
	}
	if err := checkOwner(path, fi); err != nil {
		return err
	}
	if fi.Mode().Perm()&^0o700 != 0 {
		return fmt.Errorf("store: %s has the mode %04o: it must be 0700 (run: chmod 700 %s)", path, fi.Mode().Perm(), path)
	}
	return nil
}

// checkFile refuses a key file that is not a plain file, that another user
// owns, or that has more permission bits than 0600.
func checkFile(path string) (fs.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("store: %s is not a plain file", path)
	}
	if err := checkOwner(path, fi); err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&^0o600 != 0 {
		return nil, fmt.Errorf("store: %s has the mode %04o: it must be 0600 (run: chmod 600 %s)", path, fi.Mode().Perm(), path)
	}
	return fi, nil
}

// mkdir makes a directory and its parents with the mode 0700, and checks it.
func mkdir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return CheckDir(path)
}

// ---- writing files ----

// ErrExists is returned when a file that must not be replaced exists.
var ErrExists = errors.New("store: the file exists")

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func writeTemp(dir string, data []byte, mode os.FileMode) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, ".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// createFile writes a file that must not exist. A key is written this way:
// it is never replaced.
func createFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data, mode)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrExists
		}
		return err
	}
	return syncDir(dir)
}

// replaceFile writes a file, and replaces an old file with an atomic rename.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data, mode)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// readFile reads a file of at most max bytes.
func readFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("store: %s is too large", path)
	}
	b := make([]byte, fi.Size())
	if _, err := f.ReadAt(b, 0); err != nil && fi.Size() > 0 {
		return nil, err
	}
	return b, nil
}

// ---- locks ----

// LockedError is returned when another process holds a lock.
type LockedError struct {
	Path string
	PID  int // 0 when it is not known
}

func (e *LockedError) Error() string {
	if e.PID > 0 {
		return fmt.Sprintf("store: %s is locked by another process (pid %d)", e.Path, e.PID)
	}
	return fmt.Sprintf("store: %s is locked by another process", e.Path)
}

// Lock is a lock on a file. Release it with Close.
type Lock struct{ f *os.File }

// TryLock takes an exclusive lock, and writes the process number in the
// file. It does not wait: it returns a *LockedError when the lock is held.
func TryLock(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		defer f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			e := &LockedError{Path: path}
			if b, rerr := readFile(path, 64); rerr == nil {
				_, _ = fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &e.PID)
			}
			return nil, e
		}
		return nil, err
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := fmt.Fprintf(f, "%d\n", os.Getpid()); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Lock{f}, nil
}

// lockWait takes an exclusive lock and waits for it.
func lockWait(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return &Lock{f}, nil
}

// Close releases the lock.
func (l *Lock) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Close() // closing the file releases the flock
	l.f = nil
	return err
}

// ---- key files ----

const keyFormat = "pasteless-key-v1"

type keyFile struct {
	Format     string `json:"format"`
	Signing    string `json:"signing"`
	Encryption string `json:"encryption"`
}

// KeyPair is the pair of keys of a device, a runner or a requester: ML-DSA-44
// to sign, MLKEM768-X25519 to receive (design 5.2, ADR 0042). Each private
// key is a seed of 32 bytes.
type KeyPair struct {
	sign *mldsa.PrivateKey
	enc  hpke.PrivateKey
}

// NewKeyPair makes two new random keys.
func NewKeyPair() (*KeyPair, error) {
	sign, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	enc, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, err
	}
	return &KeyPair{sign, enc}, nil
}

// Signer returns what signs for this key pair. Callers do not read the
// private key (ADR 0010).
func (k *KeyPair) Signer() crypto.Signer { return k.sign }

// Opener returns what opens sealed envelopes for this key pair.
func (k *KeyPair) Opener() hpke.PrivateKey { return k.enc }

// PublicKeys returns the public keys.
func (k *KeyPair) PublicKeys() (*mldsa.PublicKey, hpke.PublicKey) {
	return k.sign.PublicKey(), k.enc.PublicKey()
}

// KeyID is the id of the signing key.
func (k *KeyPair) KeyID() protocol.KeyID { return protocol.NewKeyID(k.sign.PublicKey()) }

// SigKey is the text of the signing key.
func (k *KeyPair) SigKey() protocol.SigKey { return protocol.NewSigKey(k.sign.PublicKey()) }

// EncKey is the text of the encryption key.
func (k *KeyPair) EncKey() protocol.EncKey { return protocol.NewEncKey(k.enc.PublicKey()) }

// EncID is the id of the encryption key.
func (k *KeyPair) EncID() protocol.EncID { return protocol.NewEncID(k.enc.PublicKey()) }

func (k *KeyPair) file() ([]byte, error) {
	enc, err := k.enc.Bytes()
	if err != nil {
		return nil, err
	}
	return protocolMarshal(&keyFile{Format: keyFormat,
		Signing:    hex.EncodeToString(k.sign.Bytes()),
		Encryption: hex.EncodeToString(enc)})
}

// CreateKey makes a new key pair and writes it to path. It fails with
// ErrExists when the file exists: a key is never replaced.
func CreateKey(path string) (*KeyPair, error) {
	k, err := NewKeyPair()
	if err != nil {
		return nil, err
	}
	return k, k.create(path)
}

// create writes the key pair to path. It fails with ErrExists when the file exists.
func (k *KeyPair) create(path string) error {
	if err := mkdir(filepath.Dir(path)); err != nil {
		return err
	}
	b, err := k.file()
	if err != nil {
		return err
	}
	return createFile(path, b, 0o600)
}

// ReadKey reads a key file. It checks the owner and the mode of the file and
// of its directory first.
func ReadKey(path string) (*KeyPair, error) {
	if err := CheckDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if _, err := checkFile(path); err != nil {
		return nil, err
	}
	b, err := readFile(path, 4096)
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := protocol.Decode(b, &kf); err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	if kf.Format != keyFormat {
		return nil, fmt.Errorf("store: %s: unknown format %q", path, kf.Format)
	}
	seed, err1 := hex.DecodeString(kf.Signing)
	enc, err2 := hex.DecodeString(kf.Encryption)
	if err1 != nil || err2 != nil || len(seed) != 32 || len(enc) != 32 {
		return nil, fmt.Errorf("store: %s: bad key", path)
	}
	sign, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, fmt.Errorf("store: %s: bad key", path)
	}
	x, err := hpke.MLKEM768X25519().NewPrivateKey(enc)
	if err != nil {
		return nil, fmt.Errorf("store: %s: bad key", path)
	}
	return &KeyPair{sign, x}, nil
}

// LoadOrCreateKey reads the key at path, or makes it when the file does not
// exist. created is true when it made the key.
func LoadOrCreateKey(path string) (k *KeyPair, created bool, err error) {
	k, err = ReadKey(path)
	if err == nil {
		return k, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	k, err = CreateKey(path)
	if errors.Is(err, ErrExists) { // another process made it at the same time
		k, err = ReadKey(path)
		return k, false, err
	}
	return k, err == nil, err
}

// ---- names of runners in paths ----

// EncodeName makes a directory name from the name of a runner (ADR 0010).
func EncodeName(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '_' || c == '@' || c == '-' || (c == '.' && i > 0)
		if ok {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	s := b.String()
	if len(s) > 200 {
		sum := sha256.Sum256([]byte(name))
		s = s[:150] + "-" + hex.EncodeToString(sum[:])[:32]
		// do not cut in the middle of a %XX
		if i := strings.LastIndex(s[:150], "%"); i >= 148 {
			s = s[:i] + "-" + hex.EncodeToString(sum[:])[:32]
		}
	}
	return s
}

// ---- the store ----

// Store is a data directory.
type Store struct{ dir string }

// Open opens the data directory, and makes it when create is true.
func Open(dir string, create bool) (*Store, error) {
	if create {
		if err := mkdir(dir); err != nil {
			return nil, err
		}
	} else if err := CheckDir(dir); err != nil {
		return nil, err
	}
	return &Store{dir}, nil
}

// Dir returns the data directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.dir}, parts...)...)
}

// deviceLock takes the lock that protects changes to the files of the device.
func (s *Store) deviceLock() (*Lock, error) {
	if err := mkdir(s.path("device")); err != nil {
		return nil, err
	}
	return lockWait(s.path("device", "lock"))
}

// DeviceKeyPath is the path of the device key.
func (s *Store) DeviceKeyPath() string { return s.path("device", "key.json") }

// AdvisorDir is the directory of the advisor of this data directory: `key.json` and `org.json`
// (ADR 0044). A data directory has at most one advisor. It makes the directory when it does not exist.
func (s *Store) AdvisorDir() (string, error) {
	dir := s.path("advisor")
	return dir, mkdir(dir)
}

// ---- runners ----

// RunnerDir is the directory of one runner.
type RunnerDir struct {
	Path string
	Name string
}

// ErrNameCollision is returned when two names make the same directory name.
var ErrNameCollision = errors.New("store: two runner names make the same directory name")

// NewRunner makes a new runner: a new key pair, and the directory that has the ID of the key as
// its name (ADR 0048). The directory has the key and no `org.json`.
func (s *Store) NewRunner() (*RunnerDir, error) {
	k, err := NewKeyPair()
	if err != nil {
		return nil, err
	}
	rd, err := s.Runner(string(k.KeyID()))
	if err != nil {
		return nil, err
	}
	if err := k.create(filepath.Join(rd.Path, "key.json")); err != nil {
		return nil, err
	}
	return rd, nil
}

// Runner opens the directory of the runner with this ID, and makes it when it does not exist. The
// ID is the key ID of the runner (ADR 0048).
func (s *Store) Runner(name string) (*RunnerDir, error) {
	if name == "" || len(name) > protocol.MaxEnv {
		return nil, errors.New("store: bad runner name")
	}
	dir := s.path("runners", EncodeName(name))
	if err := mkdir(dir); err != nil {
		return nil, err
	}
	namePath := filepath.Join(dir, "name")
	err := createFile(namePath, []byte(name), 0o600)
	if errors.Is(err, ErrExists) {
		b, rerr := readFile(namePath, 1024)
		if rerr != nil {
			return nil, rerr
		}
		if string(b) != name {
			return nil, fmt.Errorf("%w: %q and %q", ErrNameCollision, string(b), name)
		}
	} else if err != nil {
		return nil, err
	}
	return &RunnerDir{Path: dir, Name: name}, nil
}

const workingDirectoryFile = "working-directory"

// SetWorkingDirectory records the working directory of this start (ADR 0036).
func (r *RunnerDir) SetWorkingDirectory(dir string) error {
	return replaceFile(filepath.Join(r.Path, workingDirectoryFile), []byte(dir), 0o600)
}

// Key loads the key of the runner. The key ID must be the name of the directory (ADR 0048).
func (r *RunnerDir) Key() (*KeyPair, error) {
	k, err := ReadKey(filepath.Join(r.Path, "key.json"))
	if err != nil {
		return nil, err
	}
	if string(k.KeyID()) != r.Name {
		return nil, fmt.Errorf("store: the key in %s is not the key %s", r.Path, r.Name)
	}
	return k, nil
}

// Remove deletes the directory of the runner, with its key. A runner that did not join uses it.
func (r *RunnerDir) Remove() error { return os.RemoveAll(r.Path) }

// Lock takes the lock of the runner. It returns a *LockedError when another
// runner with this name runs (design 2.1).
func (r *RunnerDir) Lock() (*Lock, error) { return TryLock(filepath.Join(r.Path, "lock")) }

// ---- helpers for the packages that keep state in a runner directory ----

// MkdirPrivate makes a directory with the mode 0700, and checks it.
func MkdirPrivate(path string) error { return mkdir(path) }

// WriteAtomic writes a file with the mode 0600. A reader sees the old file or
// the new file, never half of a file (ADR 0010).
func WriteAtomic(path string, data []byte) error { return replaceFile(path, data, 0o600) }

// ReadSmall reads a file of at most max bytes.
func ReadSmall(path string, max int64) ([]byte, error) { return readFile(path, max) }

// RunnerInfo is a runner directory in the data directory.
type RunnerInfo struct {
	Name string // the exact name, from the file `name`
	Path string
	Dir  string // the working directory of the last start, from the file `working-directory` (ADR 0036). "": no file
}

// ListRunners returns the runners that have a directory, in the order of their
// names. A directory with no readable `name` file is left out.
func (s *Store) ListRunners() ([]RunnerInfo, error) {
	ents, err := os.ReadDir(s.path("runners"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []RunnerInfo
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		dir := s.path("runners", e.Name())
		b, err := readFile(filepath.Join(dir, "name"), 1024)
		if err != nil || len(b) == 0 || EncodeName(string(b)) != e.Name() {
			continue
		}
		wd, err := readFile(filepath.Join(dir, workingDirectoryFile), 4096)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		out = append(out, RunnerInfo{Name: string(b), Path: dir, Dir: string(wd)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
