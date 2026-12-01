package redact

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Decoding follows the decoder of gitleaks: percent encoding, Unicode escapes, hex and base64. A
// text that is encoded is decoded in its place, and the rules run again on the result. A secret
// that a rule finds there is not in the text as it is, so the text that it comes from is replaced:
// all of the encoded part, and the plain text around it that belongs to the secret. A part can hold
// another encoded part, so this runs up to maxDepth times.

const maxDepth = 5 // the same as the default of gitleaks

// An encoded part is, in this order of choice: from a % escape to the last one on the line; a run of
// U+XXXX or of \uXXXX; a run of 32 or more hex digits; a run of 16 or more characters of base64.
var encoded = regexp.MustCompile(`(%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?)` +
	`|((?:U\+[0-9A-Fa-f]{4}(?:\s|$))+|(?i:(?:\\{1,2}u[0-9A-Fa-f]{4})+))` +
	`|([0-9A-Fa-f]{32,})` +
	`|([\w/+-]{16,}={0,2})`)

// segment is a part that was decoded. start and end are its place in the decoded text.
type segment struct{ start, end int }

// decodePass decodes each encoded part of the text, in its place. src says, for each byte of the
// text, where it comes from in the original text (nil: the byte is where it was). It gives the new
// text and its src, and the parts that it decoded.
func decodePass(text string, src [][2]int) (string, [][2]int, []segment) {
	var (
		sb    strings.Builder
		next  [][2]int
		segs  []segment
		last  int
		plain = func(a, b int) {
			sb.WriteString(text[a:b])
			for i := a; i < b; i++ {
				next = append(next, at(src, i))
			}
		}
	)
	for _, m := range encoded.FindAllStringSubmatchIndex(text, -1) {
		var dec string
		switch part := text[m[0]:m[1]]; {
		case m[2] >= 0:
			dec = decodePercent(part)
		case m[4] >= 0:
			dec = decodeUnicode(part)
		case m[6] >= 0:
			dec = decodeHex(part)
		default:
			dec = decodeBase64(part)
		}
		if dec == "" {
			continue
		}
		plain(last, m[0])
		orig := at(src, m[0])
		for i := m[0] + 1; i < m[1]; i++ {
			o := at(src, i)
			orig = [2]int{min(orig[0], o[0]), max(orig[1], o[1])}
		}
		segs = append(segs, segment{sb.Len(), sb.Len() + len(dec)})
		sb.WriteString(dec)
		for range len(dec) {
			next = append(next, orig)
		}
		last = m[1]
	}
	if len(segs) == 0 {
		return text, src, nil
	}
	plain(last, len(text))
	return sb.String(), next, segs
}

func at(src [][2]int, i int) [2]int {
	if src == nil {
		return [2]int{i, i + 1}
	}
	return src[i]
}

// scan runs the rules on the text, and on each decoded form of it. It gives the secrets that the
// rules found, the places of the original text that hold an encoded secret, and the names of the
// rules.
func scan(text string, rs []rule) (values []string, ranges [][2]int, names map[string]bool) {
	hits, names := findAll(text, rs)
	for _, h := range hits {
		values = append(values, h.secret)
	}
	cur, src := text, [][2]int(nil)
	for range maxDepth {
		next, nsrc, segs := decodePass(cur, src)
		if len(segs) == 0 {
			break
		}
		hits, n := findAll(next, rs)
		for _, h := range hits {
			// A match that is in no decoded part was found in an earlier pass.
			if !slices.ContainsFunc(segs, func(s segment) bool { return h.start < s.end && s.start < h.end }) {
				continue
			}
			values = append(values, h.secret)
			// The secret can have plain text next to the decoded part: take all of it.
			r := nsrc[h.from]
			for i := h.from + 1; i < h.to; i++ {
				r = [2]int{min(r[0], nsrc[i][0]), max(r[1], nsrc[i][1])}
			}
			ranges = append(ranges, r)
		}
		for k := range n {
			names[k] = true
		}
		cur, src = next, nsrc
	}
	return values, ranges, names
}

// replaceRanges replaces each range of the text by Mark. Ranges that touch are one.
func replaceRanges(text []byte, ranges [][2]int) []byte {
	if len(ranges) == 0 {
		return text
	}
	slices.SortFunc(ranges, func(a, b [2]int) int { return a[0] - b[0] })
	var out []byte
	last := 0
	for i := 0; i < len(ranges); {
		a, b := ranges[i][0], ranges[i][1]
		for i++; i < len(ranges) && ranges[i][0] <= b; i++ {
			b = max(b, ranges[i][1])
		}
		out = append(out, text[last:a]...)
		out = append(out, Mark...)
		last = b
	}
	return append(out, text[last:]...)
}

// printable is what gitleaks accepts in a decoded text: ASCII from tab to `~`.
func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x09 || c > 0x7e {
			return false
		}
	}
	return true
}

// decodePercent decodes the % escapes of a text. It gives "" when an escape is not printable text.
func decodePercent(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			c := unhex(s[i+1])<<4 | unhex(s[i+2])
			if !printable([]byte{c}) {
				return ""
			}
			b = append(b, c)
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

var unicodeEscape = regexp.MustCompile(`U\+([0-9A-Fa-f]{4})\s?|(?i:\\{1,2}u([0-9A-Fa-f]{4}))`)

// decodeUnicode replaces each U+XXXX and each \uXXXX by its character.
func decodeUnicode(s string) string {
	return unicodeEscape.ReplaceAllStringFunc(s, func(m string) string {
		h := strings.TrimLeft(strings.TrimRight(m, " \t\n\r\f\v"), `U+\uU`)
		n, err := strconv.ParseUint(h, 16, 32)
		if err != nil {
			return m
		}
		return string(rune(n))
	})
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// decodeBase64 decodes standard base64 or base64url. It gives "" for a text that has no digit,
// `+`, `/`, `-` or `_` (a word), that does not decode, or that does not decode to printable text.
func decodeBase64(s string) string {
	if !strings.ContainsAny(s, "0123456789+/-_") {
		return ""
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && printable(b) {
		return string(b)
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && printable(b) {
		return string(b)
	}
	return ""
}

// decodeHex decodes an even number of hex digits to printable text. It gives "" for a text that
// has no digit 0 to 9.
func decodeHex(s string) string {
	if len(s)%2 != 0 || !strings.ContainsAny(s, "0123456789") {
		return ""
	}
	b := make([]byte, len(s)/2)
	for i := range b {
		hi, lo := unhex(s[2*i]), unhex(s[2*i+1])
		b[i] = hi<<4 | lo
	}
	if !printable(b) {
		return ""
	}
	return string(b)
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}
