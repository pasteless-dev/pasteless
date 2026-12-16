package secrets

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Limits of the check of the output. A value that is shorter than minValue is not looked for:
// it is too common ("true", "root").
const (
	minValue     = 8
	maxFiles     = 100     // files read in the exposed paths
	maxFileSize  = 1 << 20 // bytes read from one file
	maxValues    = 2000    // values that the check keeps
	maxBlobs     = 200     // base64 blobs that the check decodes in one output
	maxCandidate = 4096    // the longest value
	minBlob      = 16      // the shortest base64 text that the check decodes
)

// gitNoise tells if a path is a part of a `.git` directory that has no secret that the check can
// find: the objects are compressed, and the hooks, the logs, the index and the description are not
// credentials. The
// file `config` and the others are read, because a remote URL can hold a credential (ADR 0056).
func gitNoise(path string) bool {
	if filepath.Base(filepath.Dir(path)) != ".git" {
		return false
	}
	switch filepath.Base(path) {
	case "objects", "hooks", "logs", "index", "description":
		return true
	}
	return false
}

// Values returns the values that look like secrets in the exposed paths: in each file, the
// text after `=` or `:`, each word, and each whole line. A path that is a directory gives the
// values of the files in it. The check looks for these values in the output of the command.
func Values(paths []string) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	add := func(s string) {
		s = strings.Trim(strings.TrimSpace(s), `"'`)
		if len(s) < minValue || len(s) > maxCandidate || strings.HasPrefix(s, "---") || seen[s] || len(out) >= maxValues {
			return
		}
		seen[s] = true
		out = append(out, []byte(s))
	}
	files := 0
	read := func(path string) {
		if files >= maxFiles {
			return
		}
		files++
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		buf := make([]byte, maxFileSize)
		n, _ := f.Read(buf)
		for _, line := range strings.Split(string(buf[:n]), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			add(line)
			// The name of a variable is not a secret: the words come from what follows it.
			rest := line
			if i := strings.IndexAny(line, "=:"); i >= 0 {
				rest = line[i+1:]
				add(rest)
			}
			for _, w := range strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune(" \t=:,;\"'<>(){}[]@/?&", r) }) {
				add(w)
			}
		}
	}
	for _, p := range paths {
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			if fi.Mode().IsRegular() {
				read(p)
			}
			continue
		}
		_ = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if path != p && gitNoise(path) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				read(path)
			}
			return nil
		})
	}
	return out
}

var blobRE = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)

// Redact replaces each value in an output with `[REDACTED]`, and tells if it replaced one. It
// looks for a value as it is, URL-encoded, or inside base64 text (the standard and the URL
// alphabets). It looks at the base64 text with each of the four starting points, so that a value
// that is not at the start of a group is found. For base64 text that holds a value, it replaces
// the whole text. A longer value goes first, so that a value inside another one leaves no part.
func Redact(values [][]byte, out []byte) ([]byte, bool) {
	if len(out) == 0 || len(values) == 0 {
		return out, false
	}
	sorted := slices.Clone(values)
	slices.SortStableFunc(sorted, func(a, b []byte) int { return len(b) - len(a) })
	changed := false
	for _, v := range sorted {
		s := string(v)
		for _, form := range []string{s, url.QueryEscape(s), url.PathEscape(s)} {
			if bytes.Contains(out, []byte(form)) {
				out = bytes.ReplaceAll(out, []byte(form), mark)
				changed = true
			}
		}
	}
	// The matches of the base64 pattern, with their places: the text that the output has now.
	var res []byte
	last := 0
	for _, loc := range blobRE.FindAllIndex(out, maxBlobs) {
		if !decodesTo(string(out[loc[0]:loc[1]]), sorted) {
			continue
		}
		res = append(append(res, out[last:loc[0]]...), mark...)
		last, changed = loc[1], true
	}
	if last > 0 {
		out = append(res, out[last:]...)
	}
	return out, changed
}

var mark = []byte("[REDACTED]")

// decodesTo tells if a base64 text, decoded from one of its four starting points, has a value.
func decodesTo(blob string, values [][]byte) bool {
	text := strings.TrimRight(blob, "=")
	for start := 0; start < 4 && start < len(text); start++ {
		t := text[start:]
		if len(t) < minBlob {
			break
		}
		if len(t)%4 == 1 {
			t = t[:len(t)-1]
		}
		for _, dec := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			b, err := dec.DecodeString(t)
			if err != nil {
				continue
			}
			for _, v := range values {
				if bytes.Contains(b, v) {
					return true
				}
			}
		}
	}
	return false
}
