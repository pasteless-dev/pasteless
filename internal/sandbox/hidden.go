package sandbox

import (
	"os"
	"path/filepath"

	"github.com/pasteless-dev/pasteless/internal/store"
)

// StatePaths returns the paths of the state of Pasteless that no command may
// see (ADR 0010): the data directory of this runner and the default data
// directory, the directory of the sockets, and the directory of the requester.
func StatePaths(dataDir string) []string {
	var p []string
	add := func(s string, err error) {
		if err == nil && s != "" {
			p = append(p, s)
		}
	}
	add(dataDir, nil)
	add(store.DataDir(""))
	add(store.RequesterDir())
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" {
		add(filepath.Join(rt, "pasteless"), nil)
	}
	return p
}

// DefaultSecrets returns the secret files and directories of the default list
// (design 6.4), and the sockets of the agents of the keys. The owner of the
// host can add more.
func DefaultSecrets(home string) []string {
	var p []string
	for _, rel := range []string{
		".ssh", ".gnupg", ".aws", ".kube", ".netrc", ".git-credentials", ".npmrc",
		".password-store", ".mozilla", ".config/google-chrome", ".config/chromium",
		".config/BraveSoftware",
	} {
		p = append(p, filepath.Join(home, rel))
	}
	if s := os.Getenv("SSH_AUTH_SOCK"); s != "" {
		p = append(p, s)
	}
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" {
		p = append(p, filepath.Join(rt, "gnupg"), filepath.Join(rt, "keyring"))
	}
	return p
}
