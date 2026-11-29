// Package verbs finds the verbs of a shell command, and compares them with the
// declared mode of a request (design 6.3, 6.8, ADR 0014). It parses the command
// as Bash, normalizes each simple command, and looks up its program in a
// table. It reads text and runs nothing.
//
// The rules never make a command look safer than it is. They say `read`,
// `write` or `irreversible` for what they know, and "unknown" for the rest.
// The runner rejects a request only for a *sure* verb above the declared mode.
// A command with an unknown part is never eligible for auto-accept.
package verbs

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Class is what a command does. The classes are ordered.
type Class int

const (
	Read Class = iota
	Write
	Irreversible
)

func (c Class) String() string {
	switch c {
	case Read:
		return "read"
	case Write:
		return "write"
	}
	return "irreversible"
}

// Finding is one part of the command that is above `read`, or that the rules
// cannot read.
type Finding struct {
	Program string
	Verb    string
	Class   Class
	Sure    bool   // the verb is certain: the runner may reject for it
	Unknown bool   // the rules cannot read this part
	Why     string // for an unknown part: what the rules cannot see
}

// Text is the finding in a few words, for a message: `kubectl delete`.
func (f Finding) Text() string {
	if f.Verb == "" {
		return f.Program
	}
	return f.Program + " " + f.Verb
}

// Result is what Analyze finds.
type Result struct {
	Class      Class     // the highest class of the parts that the rules know
	Classified bool      // every part is known
	Findings   []Finding // parts above `read`, and unknown parts, in the order of the command
	AlwaysAsk  []string  // the entries of the always-ask list that matched
}

// FirstSure returns the first sure finding with a class above max, if there is
// one. The runner uses it to reject a request.
func (r *Result) FirstSure(max Class) (Finding, bool) {
	for _, f := range r.Findings {
		if !f.Unknown && f.Sure && f.Class > max {
			return f, true
		}
	}
	return Finding{}, false
}

// Reason is the text of the rejection for a declared mode, or "" if the rules
// do not reject: `declared read, but kubectl delete writes`.
func (r *Result) Reason(declared Class) string {
	f, ok := r.FirstSure(declared)
	if !ok {
		return ""
	}
	what := "writes"
	if f.Class == Irreversible {
		what = "is irreversible"
	}
	return "declared " + declared.String() + ", but " + f.Text() + " " + what
}

// FirstUnknown returns the first part that the rules cannot read.
func (r *Result) FirstUnknown() (Finding, bool) {
	for _, f := range r.Findings {
		if f.Unknown {
			return f, true
		}
	}
	return Finding{}, false
}

// Limits (ADR 0014).
const (
	maxDepth  = 16   // depth of the syntax tree
	maxSimple = 100  // simple commands
	maxLevels = 3    // levels of text that the rules parse again
	maxText   = 8000 // characters of text in all
)

// An arg is a word of a simple command. lit is true when the text of the word
// is known without running anything: no variable, no substitution, no glob.
type arg struct {
	s   string
	lit bool
}

type analyzer struct {
	res    Result
	ask    [][]string
	simple int
	chars  int
	funcs  map[string]bool
}

// Analyze reads a command line. alwaysAsk has the entries that the policy adds
// to the built-in list.
func Analyze(command string, alwaysAsk []string) *Result {
	a := &analyzer{res: Result{Classified: true}, funcs: map[string]bool{}}
	for _, e := range append(append([]string{}, builtinAlwaysAsk...), alwaysAsk...) {
		if w := strings.Fields(e); len(w) > 0 {
			a.ask = append(a.ask, w)
		}
	}
	a.text(command, 0)
	return &a.res
}

func (a *analyzer) add(f Finding) {
	if f.Unknown {
		a.res.Classified = false
	} else if f.Class > a.res.Class {
		a.res.Class = f.Class
	}
	a.res.Findings = append(a.res.Findings, f)
}

func (a *analyzer) unknown(program, why string) {
	a.add(Finding{Program: program, Unknown: true, Why: why})
}

// found records a part with a class. A `read` part has no finding.
func (a *analyzer) found(program, verb string, c Class, sure bool) {
	if c > Read {
		a.add(Finding{Program: program, Verb: verb, Class: c, Sure: sure})
	}
}

func parse(src string) (*syntax.File, error) {
	return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
}

// text parses a text and classifies everything in it. level counts the texts
// that the rules parse again (the string of `bash -c`).
func (a *analyzer) text(src string, level int) {
	if level > maxLevels || a.chars+len(src) > maxText {
		a.unknown("", "the command has too much nested text")
		return
	}
	a.chars += len(src)
	f, err := parse(src)
	if err != nil {
		a.unknown("", "the parser does not read it")
		return
	}
	syntax.Walk(f, func(n syntax.Node) bool { // functions that the text defines
		if fd, ok := n.(*syntax.FuncDecl); ok && fd.Name != nil {
			a.funcs[fd.Name.Value] = true
		}
		return true
	})
	depth := 0
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			depth--
			return true
		}
		depth++
		if depth > maxDepth {
			a.unknown("", "the command is nested too deep")
			depth--
			return false
		}
		if a.simple > maxSimple {
			depth--
			return false
		}
		if !a.node(n, level) {
			depth--
			return false
		}
		return true
	})
}

// node handles one node of the tree. It returns false to skip the children.
func (a *analyzer) node(n syntax.Node, level int) bool {
	switch x := n.(type) {
	case *syntax.CallExpr:
		a.simple++
		if a.simple > maxSimple {
			a.unknown("", "the command has too many commands")
			return false
		}
		for _, as := range x.Assigns {
			a.assignment(as)
		}
		if len(x.Args) > 0 {
			a.command(words(x.Args), level)
		}
	case *syntax.DeclClause: // export, declare, typeset, readonly, local
		for _, as := range x.Args {
			a.assignment(as)
		}
	case *syntax.Stmt:
		for _, r := range x.Redirs {
			a.redirect(r)
		}
	case *syntax.CoprocClause:
		a.unknown("coproc", "a coprocess runs in the background")
	}
	return true
}

// dangerousVars are the variables that change how the shell finds or runs
// commands. An assignment to one of them makes the whole command unknown.
var dangerousVars = map[string]bool{
	"PATH": true, "LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "BASH_ENV": true, "ENV": true,
	"IFS": true, "SHELLOPTS": true, "BASHOPTS": true, "PROMPT_COMMAND": true, "CDPATH": true,
	"GLOBIGNORE": true, "BASH_XTRACEFD": true, "PS4": true,
}

func (a *analyzer) assignment(as *syntax.Assign) {
	if as.Name != nil && dangerousVars[as.Name.Value] {
		a.unknown("", "a variable that changes how commands run ("+as.Name.Value+")")
	}
}

// ---- words ----

func words(ws []*syntax.Word) []arg {
	out := make([]arg, len(ws))
	for i, w := range ws {
		s, ok := literal(w)
		out[i] = arg{s: s, lit: ok}
	}
	return out
}

// literal returns the text of a word, and true when no expansion changes it.
func literal(w *syntax.Word) (string, bool) {
	var b strings.Builder
	for i, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			s, ok := unescape(x.Value, i == 0)
			if !ok {
				return "", false
			}
			b.WriteString(s)
		case *syntax.SglQuoted:
			if x.Dollar { // $'...' has escapes
				return "", false
			}
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			if x.Dollar {
				return "", false
			}
			for _, q := range x.Parts {
				l, ok := q.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(unescapeDouble(l.Value))
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// unescape reads an unquoted literal: a backslash quotes the next character.
// The text is not literal if the shell would expand it: a glob, a brace list,
// or a tilde at the start.
func unescape(s string, first bool) (string, bool) {
	if s == "[" || s == "]" { // the command `[` is not a glob
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '*', '?', '[':
			return "", false
		case '{':
			if strings.ContainsAny(s[i:], ",") || strings.Contains(s[i:], "..") {
				return "", false
			}
			b.WriteByte(c)
		case '~':
			if first && i == 0 {
				return "", false
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// unescapeDouble reads a literal inside double quotes: a backslash quotes only
// `$`, a backtick, `"`, a backslash and a newline.
func unescapeDouble(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ---- redirections ----

// harmlessTargets are the files that a redirection can write with no effect on
// the host: the terminal, and the scratch space of the sandbox.
func harmlessTarget(p string) bool {
	switch p {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "-":
		return true
	}
	if strings.HasPrefix(p, "/dev/fd/") {
		return true
	}
	for _, d := range []string{"/tmp/", "/var/tmp/"} {
		if strings.HasPrefix(p, d) && !strings.Contains(p, "/../") && !strings.HasSuffix(p, "/..") {
			return true
		}
	}
	return false
}

func (a *analyzer) redirect(r *syntax.Redirect) {
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob, syntax.RdrInOut,
		syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob, syntax.DplOut:
	default:
		return // an input, or a here-document: its words are visited by the walk
	}
	if r.Word == nil {
		return
	}
	s, ok := literal(r.Word)
	switch {
	case !ok:
		a.unknown("", "a redirection to a name that the shell expands")
	case r.Op == syntax.DplOut && (s == "-" || isDigits(s)):
		// 2>&1 and >&-: a file descriptor, not a file
	case harmlessTarget(s):
	default:
		a.found("redirect", ">"+s, Write, false)
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
