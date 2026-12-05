package sandbox

import (
	"os"
	"path/filepath"
	"strings"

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

// defaultHome lists the secret files and directories of the default list
// (design 6.4), relative to the home directory.
var defaultHome = []string{
	// keys and tokens
	".ssh", ".gnupg", ".netrc", ".git-credentials", ".config/git/credentials",
	".vault-token", ".config/sops/age",
	// clouds and CI
	".aws", ".kube", ".config/gcloud", ".azure", ".oci", ".config/doctl",
	".config/gh", ".config/glab-cli", ".docker/config.json",
	".terraform.d/credentials.tfrc.json",
	// package registries, databases and storage
	".npmrc", ".yarnrc", ".pypirc", ".cargo/credentials.toml", ".gem/credentials",
	".m2/settings.xml", ".pgpass", ".my.cnf", ".mylogin.cnf", ".s3cfg", ".boto",
	".config/rclone",
	// password stores, key stores, browser profiles
	".password-store", ".config/op", ".local/share/keyrings", ".local/share/kwalletd",
	".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware",
	// histories: people paste secrets into commands
	".bash_history", ".zsh_history", ".local/share/fish/fish_history",
	".psql_history", ".mysql_history",
}

// runtimeSockets are the sockets of the container runtimes (design 6.4). A network namespace
// does not hide a socket that is a file, and a runtime socket gives control of the host. The
// paths with no slash at the start are below $XDG_RUNTIME_DIR.
var runtimeSockets = []string{
	"/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock",
	"docker.sock", "podman/podman.sock",
}

// DefaultSecrets returns the secret files and directories of the default list
// (design 6.4), the sockets of the agents of the keys, and the sockets of the container
// runtimes. The owner of the host can add more. Files in the working directory are found by the runner
// (IsProjectSecret).
func DefaultSecrets(home string) []string {
	var p []string
	for _, rel := range defaultHome {
		p = append(p, filepath.Join(home, rel))
	}
	if s := os.Getenv("SSH_AUTH_SOCK"); s != "" {
		p = append(p, s)
	}
	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt != "" {
		p = append(p, filepath.Join(rt, "gnupg"), filepath.Join(rt, "keyring"))
	}
	for _, s := range runtimeSockets {
		switch {
		case filepath.IsAbs(s):
			p = append(p, s)
		case rt != "":
			p = append(p, filepath.Join(rt, s))
		}
	}
	return p
}

// IsProjectSecret reports whether a file name in a project is on the default
// list (design 6.4): environment files, and the files of Terraform that hold
// values. The names of files that are meant to be read stay visible.
func IsProjectSecret(name string) bool {
	switch name {
	case ".env", ".envrc":
		return true
	}
	if rest, ok := strings.CutPrefix(name, ".env."); ok {
		switch rest {
		case "example", "sample", "template", "dist", "defaults":
			return false
		}
		return rest != ""
	}
	if strings.HasSuffix(name, ".tfvars") || strings.HasSuffix(name, ".tfvars.json") {
		return true
	}
	return name == "terraform.tfstate" || strings.HasPrefix(name, "terraform.tfstate.")
}
