// Package secrets decides which secret files a command can see, and checks the output of a
// command for the values of the secret files that it could see (design 6.4, ADR 0029).
package secrets

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pasteless-dev/pasteless/internal/sandbox"
)

// Limits of the scan of the working directory (design 6.4). They are a first choice.
const (
	MaxDepth   = 6      // directories below the working directory
	MaxEntries = 20_000 // entries that the scan looks at
)

// ScanProject finds the files of the project that are secrets (`.env`, `*.tfvars`, ...):
// the working directory and the directories below it, to MaxDepth directories and at most
// MaxEntries entries. It skips `.git` and `node_modules`, and it does not follow a link.
// truncated is true when a limit stopped the scan: a file that it did not see is not hidden.
func ScanProject(dir string) (files []string, truncated bool) {
	entries := 0
	var walk func(d string, depth int)
	walk = func(d string, depth int) {
		ents, err := os.ReadDir(d)
		if err != nil {
			return
		}
		for _, e := range ents {
			if truncated {
				return
			}
			if entries++; entries > MaxEntries {
				truncated = true
				return
			}
			name := e.Name()
			if e.IsDir() {
				if name != ".git" && name != "node_modules" && depth < MaxDepth {
					walk(filepath.Join(d, name), depth+1)
				}
				continue
			}
			if sandbox.IsProjectSecret(name) {
				files = append(files, filepath.Join(d, name))
			}
		}
	}
	walk(dir, 0)
	return files, truncated
}

// Plan says what a command sees of the secret files.
type Plan struct {
	// Hide are the paths to hide for the run: the paths that never show, the list, and the
	// project files that the scan found, minus what the request exposes.
	Hide []string
	// Exposed are the hidden paths that the request shows to the command. The output of the
	// command is checked for their values.
	Exposed []string
	// NotHidden are the names of the request that match no hidden path. They change nothing.
	NotHidden []string
	// Refused are the names that match a path that never shows (the state of Pasteless).
	Refused []string
	// Truncated is true when a limit stopped the scan of the project.
	Truncated bool
}

// Make plans a run. always are the paths that no request can show. list are the secret files
// of the list (design 6.4). names are the names that the request gives with `--unhide`: a path
// (`~` is the home directory, a relative path starts in dir), or `ssh-agent`. A name shows a
// hidden path when it is that path, or inside it: a hidden directory shows whole.
func Make(always, list []string, dir, home, sshSock string, names []string) Plan {
	project, truncated := ScanProject(dir)
	p := Plan{Truncated: truncated}
	p.Hide = append(p.Hide, always...)
	hidden := append(append([]string(nil), list...), project...)
	shown := map[string]bool{}
	for _, name := range names {
		path := resolve(name, dir, home, sshSock)
		matched := false
		for _, h := range always {
			if covers(h, path) {
				p.Refused = append(p.Refused, name)
				matched = true
			}
		}
		for _, h := range hidden {
			if !matched && covers(h, path) {
				shown[filepath.Clean(h)] = true
				matched = true
			}
		}
		if !matched {
			p.NotHidden = append(p.NotHidden, name)
		}
	}
	for _, h := range hidden {
		if shown[filepath.Clean(h)] {
			if !slices.Contains(p.Exposed, h) {
				p.Exposed = append(p.Exposed, h)
			}
			continue
		}
		p.Hide = append(p.Hide, h)
	}
	return p
}

// resolve turns the name in a request into an absolute path.
func resolve(name, dir, home, sshSock string) string {
	switch {
	case name == "ssh-agent":
		return sshSock
	case name == "~":
		return home
	case strings.HasPrefix(name, "~/"):
		return filepath.Join(home, name[2:])
	case filepath.IsAbs(name):
		return filepath.Clean(name)
	}
	return filepath.Join(dir, name)
}

// covers tells if a path is the hidden path, or is inside it.
func covers(hidden, path string) bool {
	hidden, path = filepath.Clean(hidden), filepath.Clean(path)
	if hidden == "" || hidden == "." || path == "" || path == "." {
		return false
	}
	return path == hidden || strings.HasPrefix(path, hidden+string(filepath.Separator))
}

// Display writes a path for the user: relative to the working directory, or with `~`.
func Display(path, dir, home string) string {
	if rel, err := filepath.Rel(dir, path); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
		return rel
	}
	if home != "" {
		if rel, err := filepath.Rel(home, path); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("~", rel)
		}
	}
	return path
}
