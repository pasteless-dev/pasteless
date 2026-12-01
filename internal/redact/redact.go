// Package redact finds secrets in the output of a command, and replaces them (design 6.4,
// ADR 0031). It is a small copy of the engine of gitleaks: a rule has a regular expression, a
// capture group that holds the secret, keywords, a minimum entropy and allowlists. The rules
// of gitleaks are in rules_gen.go, and the rules of Pasteless are in rules.go.
//
// The engine does less than gitleaks. It has no file names, no commits and no composite rules.
// It does not decode base64 or hex (ADR 0031, open questions).
package redact

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Mark replaces each secret in the text.
const Mark = "[REDACTED]"

// MaxText is the most bytes that the engine reads. The sandbox keeps 16 KiB for each stream, so
// this limit is never reached by a command. A text above it is not checked, and the caller
// must withhold it.
const MaxText = 1 << 20

// ErrCannotTell is the error when the engine cannot say that the text is clean.
var ErrCannotTell = errors.New("the text cannot be checked for secrets")

// ruleSpec is a rule, as source code. allowSpec is an allowlist.
type ruleSpec struct {
	ID       string
	Regex    string
	Group    int     // the capture group that holds the secret. 0: the first group that is not empty
	Entropy  float64 // the secret must have more entropy than this. 0: no check
	Keywords []string
	Allow    []allowSpec
	Skip     func(secret string) bool // for the rules of Pasteless: a value that is not a secret
}

type allowSpec struct {
	And       bool   // all the checks must be true. The default is that one is enough
	Target    string // what the regexes read: "" the secret, "match" the whole match, "line" the line
	Regexes   []string
	Stopwords []string // in lower case
}

type rule struct {
	id       string
	re       *regexp.Regexp
	group    int
	entropy  float64
	keywords []string
	allow    []allow
	skip     func(string) bool
}

type allow struct {
	and       bool
	target    string
	regexes   []*regexp.Regexp
	stopwords []string
}

var (
	once   sync.Once
	rules  []rule
	global allow
)

func compile(s []allowSpec) []allow {
	var out []allow
	for _, a := range s {
		out = append(out, makeAllow(a))
	}
	return out
}

func makeAllow(a allowSpec) allow {
	o := allow{and: a.And, target: a.Target, stopwords: a.Stopwords}
	for _, r := range a.Regexes {
		o.regexes = append(o.regexes, regexp.MustCompile(r))
	}
	return o
}

// load compiles the rules at the first use. A rule that does not compile is a mistake in the
// source, and a test finds it.
func load() {
	global = makeAllow(upstreamAllow)
	for _, s := range slices.Concat(upstreamRules, ourRules) {
		rules = append(rules, rule{id: s.ID, re: regexp.MustCompile(s.Regex), group: s.Group, entropy: s.Entropy,
			keywords: s.Keywords, allow: compile(s.Allow), skip: s.Skip})
	}
}

// Redact gives the text with each secret replaced by Mark, and the names of the rules that
// found one. The text is not changed when it has none. A value that a rule found is replaced
// in every place where it is in the text, the longest first, also where no rule matches it. A
// secret that is in base64 or in hex is found too, and the whole encoded text is replaced.
func Redact(text []byte) (out []byte, found []string, err error) {
	if len(text) > MaxText {
		return nil, nil, fmt.Errorf("%w: %d bytes is more than %d", ErrCannotTell, len(text), MaxText)
	}
	once.Do(load)
	values, ranges, names := scan(string(text), rules)
	if len(values) == 0 {
		return text, nil, nil
	}
	out = replaceRanges(text, ranges)
	slices.Sort(values)
	values = slices.Compact(values)
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	for _, v := range values {
		out = bytes.ReplaceAll(out, []byte(v), []byte(Mark))
	}
	for n := range names {
		found = append(found, n)
	}
	slices.Sort(found)
	return out, found, nil
}

// hit is a secret that a rule found, and where the match is in the text.
type hit struct {
	secret     string
	start, end int // the match
	from, to   int // the secret, inside the match
}

// findAll gives what the rules find in the text, and the names of the rules.
func findAll(text string, rs []rule) (hits []hit, names map[string]bool) {
	lower := strings.ToLower(text)
	names = map[string]bool{}
	for i := range rs {
		r := &rs[i]
		if !r.hasKeyword(lower) {
			continue
		}
		for _, h := range r.find(text) {
			hits = append(hits, h)
			names[r.id] = true
		}
	}
	return hits, names
}

// hasKeyword is the quick check of gitleaks: a rule with keywords runs only on a text that has
// one of them.
func (r *rule) hasKeyword(lower string) bool {
	if len(r.keywords) == 0 {
		return true
	}
	for _, k := range r.keywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

// find gives the secrets that the rule finds in the text. It does what detectRule of gitleaks
// does: it takes the match, and runs the expression on the match again to take the group.
func (r *rule) find(text string) []hit {
	var out []hit
	for _, ix := range r.re.FindAllStringIndex(text, -1) {
		lead := len(text[ix[0]:ix[1]]) - len(strings.TrimLeft(text[ix[0]:ix[1]], "\n"))
		match := strings.Trim(text[ix[0]:ix[1]], "\n")
		secret, from := match, 0
		if g := r.re.FindStringSubmatchIndex(match); len(g) >= 4 {
			if r.group > 0 {
				from, secret = g[2*r.group], match[g[2*r.group]:g[2*r.group+1]]
			} else {
				for i := 2; i+1 < len(g); i += 2 {
					if g[i] >= 0 && g[i+1] > g[i] {
						from, secret = g[i], match[g[i]:g[i+1]]
						break
					}
				}
			}
		}
		if secret == "" || (r.entropy != 0 && entropy(secret) <= r.entropy) || (r.skip != nil && r.skip(secret)) {
			continue
		}
		line := lineOf(text, ix[0], ix[1])
		if global.allows(secret, match, line) || r.allowed(secret, match, line) {
			continue
		}
		at := ix[0] + lead + from
		out = append(out, hit{secret, ix[0], ix[1], at, at + len(secret)})
	}
	return out
}

func (r *rule) allowed(secret, match, line string) bool {
	for i := range r.allow {
		if r.allow[i].allows(secret, match, line) {
			return true
		}
	}
	return false
}

// allows is checkFindingAllowed of gitleaks, with no file name and no commit.
func (a *allow) allows(secret, match, line string) bool {
	target := secret
	switch a.target {
	case "match":
		target = match
	case "line":
		target = line
	}
	re := slices.ContainsFunc(a.regexes, func(r *regexp.Regexp) bool { return r.MatchString(target) })
	low := strings.ToLower(secret)
	stop := slices.ContainsFunc(a.stopwords, func(w string) bool { return strings.Contains(low, w) })
	if !a.and {
		return re || stop
	}
	return (len(a.regexes) == 0 || re) && (len(a.stopwords) == 0 || stop)
}

// lineOf gives the line of the text that has the match, up to the end of the match.
func lineOf(text string, start, end int) string {
	a := strings.LastIndexByte(text[:start], '\n') + 1
	b := len(text)
	if i := strings.IndexByte(text[end:], '\n'); i >= 0 {
		b = end + i
	}
	return text[a:b]
}

// entropy is the Shannon entropy of the text, in bits for each character.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	count := map[rune]int{}
	for _, c := range s {
		count[c]++
	}
	var e float64
	inv := 1.0 / float64(len(s))
	for _, n := range count {
		f := float64(n) * inv
		e -= f * math.Log2(f)
	}
	return e
}
