package secrets

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
			if err == nil && d.Type().IsRegular() {
				read(path)
			}
			return nil
		})
	}
	return out
}

var blobRE = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)

// Leaks tells if an output has one of the values: as it is, URL-encoded, or inside base64 text
// (the standard and the URL alphabets). It looks at the base64 text with each of the four
// starting points, so that a value that is not at the start of a group is found.
func Leaks(values [][]byte, outputs ...[]byte) bool {
	for _, out := range outputs {
		if len(out) == 0 {
			continue
		}
		for _, v := range values {
			if bytes.Contains(out, v) {
				return true
			}
			s := string(v)
			for _, enc := range []string{url.QueryEscape(s), url.PathEscape(s)} {
				if enc != s && bytes.Contains(out, []byte(enc)) {
					return true
				}
			}
		}
		for _, blob := range decodedBlobs(out) {
			for _, v := range values {
				if bytes.Contains(blob, v) {
					return true
				}
			}
		}
	}
	return false
}

// decodedBlobs finds the base64 texts of an output and decodes them.
func decodedBlobs(out []byte) [][]byte {
	var res [][]byte
	for _, m := range blobRE.FindAll(out, maxBlobs) {
		text := strings.TrimRight(string(m), "=")
		for start := 0; start < 4 && start < len(text); start++ {
			t := text[start:]
			if len(t) < minBlob {
				break
			}
			if len(t)%4 == 1 {
				t = t[:len(t)-1]
			}
			if b, err := base64.RawStdEncoding.DecodeString(t); err == nil {
				res = append(res, b)
			}
			if b, err := base64.RawURLEncoding.DecodeString(t); err == nil {
				res = append(res, b)
			}
		}
	}
	return res
}
