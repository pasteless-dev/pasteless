package verbs

import (
	"path"
	"strings"
)

// builtinAlwaysAsk is the built-in always-ask list (design 6.8, ADR 0014).
var builtinAlwaysAsk = []string{
	"sudo", "doas", "pkexec", "su", "reboot", "poweroff", "shutdown", "halt", "boltctl authorize",
	"systemctl poweroff", "systemctl reboot", "systemctl halt", "systemctl suspend", "systemctl hibernate",
}

// standardDirs are the directories whose programs the rules know by name.
var standardDirs = map[string]bool{
	"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
}

// programName finds the name of the program of a simple command.
func (a *analyzer) programName(w arg) (string, bool) {
	if !w.lit || w.s == "" {
		a.unknown("", "a program name that a variable, a glob or a brace expansion makes")
		return "", false
	}
	if !strings.Contains(w.s, "/") {
		return w.s, true
	}
	if path.IsAbs(w.s) && path.Clean(w.s) == w.s && standardDirs[path.Dir(w.s)] {
		return path.Base(w.s), true
	}
	a.unknown(w.s, "a program in a path that the rules do not know")
	return "", false
}

// command classifies one simple command. args[0] is the program. It follows a
// wrapper to the command that the wrapper runs.
func (a *analyzer) command(args []arg, level int) {
	if len(args) == 0 {
		return
	}
	name, ok := a.programName(args[0])
	if !ok {
		return
	}
	rest := args[1:]
	a.matchAlwaysAsk(name, rest)
	if a.funcs[name] {
		return // the body of a function of the command is visited anyway
	}
	switch {
	case builtins[name] != nil:
		builtins[name](a, name, rest, level)
	case wrappers[name] != nil:
		a.wrapper(name, wrappers[name], rest, level)
	case shells[name]:
		a.shell(name, rest, level)
	case interpreters[name]:
		a.unknown(name, "it runs a program in another language, or a file")
	case programs[name] != nil:
		programs[name](a, name, rest, level)
	default:
		a.unknown(name, "the program has no rule")
	}
}

// ---- the always-ask list ----

// matchAlwaysAsk applies the entries to one normalized simple command. The
// first word of an entry is the program. The other words must be among the
// words of the arguments that are not options, in order. The match is wide: it
// does not know which words are values of options. A word that the shell
// expands could be any word, so for an entry with more than one word it counts
// as a match.
func (a *analyzer) matchAlwaysAsk(name string, rest []arg) {
	for _, e := range a.ask {
		if e[0] != name {
			continue
		}
		want := e[1:]
		matched := len(want) == 0
		if !matched {
			i := 0
			unsure := false
			for _, w := range rest {
				switch {
				case !w.lit:
					unsure = true
				case strings.HasPrefix(w.s, "-"):
				case i < len(want) && w.s == want[i]:
					i++
				}
			}
			matched = i == len(want) || unsure
		}
		if matched {
			a.res.AlwaysAsk = appendOnce(a.res.AlwaysAsk, strings.Join(e, " "))
		}
	}
}

func appendOnce(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

// ---- builtins and keywords ----

type builtinFn func(a *analyzer, name string, rest []arg, level int)

func readBuiltin(*analyzer, string, []arg, int) {}

func unknownBuiltin(why string) builtinFn {
	return func(a *analyzer, name string, _ []arg, _ int) { a.unknown(name, why) }
}

var builtins map[string]builtinFn

func init() {
	builtins = map[string]builtinFn{
		"eval":      unknownBuiltin("it runs text that the rules cannot read"),
		"source":    unknownBuiltin("it runs a file"),
		".":         unknownBuiltin("it runs a file"),
		"trap":      unknownBuiltin("it runs text later"),
		"alias":     unknownBuiltin("an alias changes what a command means"),
		"enable":    unknownBuiltin("it changes the builtins"),
		"coproc":    unknownBuiltin("a coprocess runs in the background"),
		"exec":      execBuiltin,
		"command":   commandBuiltin,
		"builtin":   func(a *analyzer, _ string, rest []arg, level int) { a.command(rest, level) },
		"shopt":     shoptBuiltin,
		"hash":      hashBuiltin,
		"mapfile":   mapfileBuiltin,
		"readarray": mapfileBuiltin,
		"kill":      killBuiltin,
	}
	for _, n := range []string{"cd", "pushd", "popd", "dirs", "set", "unset", "ulimit", "umask", "wait", "exit",
		"return", "true", "false", ":", "test", "[", "echo", "printf", "read", "type", "local", "jobs", "fg",
		"bg", "disown", "let", "shift", "getopts", "pwd", "times", "help", "unalias", "break", "continue",
		"declare", "typeset", "export", "readonly", "history", "bind", "complete", "compgen", "caller",
		"suspend", "logout"} {
		builtins[n] = readBuiltin
	}
}

// execBuiltin: `exec CMD` is CMD. `exec` with only redirections is a no-op here.
func execBuiltin(a *analyzer, _ string, rest []arg, level int) {
	for len(rest) > 0 && rest[0].lit && strings.HasPrefix(rest[0].s, "-") {
		if rest[0].s == "-a" && len(rest) > 1 {
			rest = rest[1:]
		}
		rest = rest[1:]
	}
	a.command(rest, level)
}

// commandBuiltin: `command -v X` is a query. `command X` is X.
func commandBuiltin(a *analyzer, name string, rest []arg, level int) {
	for len(rest) > 0 && rest[0].lit && strings.HasPrefix(rest[0].s, "-") {
		if strings.ContainsAny(rest[0].s, "vV") {
			return
		}
		rest = rest[1:]
	}
	a.command(rest, level)
}

func shoptBuiltin(a *analyzer, name string, rest []arg, _ int) {
	for _, w := range rest {
		if !w.lit || w.s == "expand_aliases" {
			a.unknown(name, "it can turn on aliases")
			return
		}
	}
}

func hashBuiltin(a *analyzer, name string, rest []arg, _ int) {
	for _, w := range rest {
		if !w.lit || strings.HasPrefix(w.s, "-") && strings.ContainsAny(w.s, "p") {
			a.unknown(name, "it can set the path of a program")
			return
		}
	}
}

func mapfileBuiltin(a *analyzer, name string, rest []arg, _ int) {
	for _, w := range rest {
		if w.lit && strings.HasPrefix(w.s, "-") && !strings.HasPrefix(w.s, "--") && strings.ContainsAny(w.s, "C") {
			a.unknown(name, "it runs a callback")
			return
		}
	}
}

// killBuiltin: `kill -l` lists the signals. Any other `kill` sends one.
func killBuiltin(a *analyzer, name string, rest []arg, _ int) {
	for _, w := range rest {
		if w.lit && (w.s == "-l" || w.s == "-L") {
			return
		}
	}
	a.found(name, "", Write, true)
}

// ---- wrappers ----

// A wrapper runs the command that follows its options. The spec lists the
// options of the wrapper, so that the rules find that command. An option that
// the spec does not list makes the command unknown: it could take a value.
type wrapperSpec struct {
	flags  map[string]bool   // options with no value
	vals   map[string]bool   // options with a value
	bad    map[string]string // options that make the command unknown, with the reason
	pos    int               // words before the command (the duration of `timeout`)
	assign bool              // NAME=VALUE words before the command (`env`)
}

func set(l ...string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, s := range l {
		m[s] = true
	}
	return m
}

var wrappers map[string]*wrapperSpec

func init() {
	wrappers = map[string]*wrapperSpec{
		"sudo": {flags: set("-E", "-H", "-n", "-b", "-k", "-P", "-S", "-A", "--preserve-env", "--non-interactive"),
			vals: set("-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-T", "-U", "-R", "--user", "--group", "--host", "--prompt"),
			bad:  map[string]string{"-i": "it starts a shell", "-s": "it starts a shell", "-e": "it edits a file", "-l": "it lists", "-v": "it only checks", "-K": "it resets", "--login": "it starts a shell", "--shell": "it starts a shell", "--edit": "it edits a file"}},
		"doas": {flags: set("-n", "-s"), vals: set("-u"),
			bad: map[string]string{"-C": "it reads a config file", "-s": "it starts a shell"}},
		"pkexec": {flags: set("--disable-internal-agent", "--keep-cwd"), vals: set("--user")},
		"env": {flags: set("-i", "-0", "-v", "--ignore-environment", "--null", "--debug"),
			vals:   set("-u", "-C", "--unset", "--chdir"),
			bad:    map[string]string{"-S": "it splits a string into words", "--split-string": "it splits a string into words"},
			assign: true},
		"nice":    {flags: set(), vals: set("-n", "--adjustment")},
		"nohup":   {},
		"timeout": {flags: set("--foreground", "--preserve-status", "-v", "--verbose"), vals: set("-k", "-s", "--kill-after", "--signal"), pos: 1},
		"time": {flags: set("-p", "-v", "-a", "--portability", "--verbose", "--append"), vals: set("-f", "--format"),
			bad: map[string]string{"-o": "it writes a file", "--output": "it writes a file"}},
		"stdbuf": {vals: set("-i", "-o", "-e", "--input", "--output", "--error")},
		"ionice": {flags: set("-t", "--ignore"), vals: set("-c", "-n", "--class", "--classdata"),
			bad: map[string]string{"-p": "it changes a running process", "-P": "it changes processes", "-u": "it changes processes"}},
		"setsid": {flags: set("-c", "-f", "-w", "--ctty", "--fork", "--wait")},
		"xargs": {flags: set("-0", "-r", "-t", "-p", "-x", "-o", "--null", "--no-run-if-empty", "--verbose", "--interactive", "--open-tty", "--exit"),
			vals: set("-I", "-n", "-P", "-s", "-d", "-E", "-L", "-a", "--max-args", "--max-procs", "--max-chars", "--delimiter", "--eof", "--max-lines", "--arg-file", "--replace")},
	}
}

// wrapper skips the options of a wrapper, and classifies the command after
// them. A wrapper with no command after it (`env`, `nice`) only prints.
func (a *analyzer) wrapper(name string, spec *wrapperSpec, rest []arg, level int) {
	pos := 0
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.lit {
			a.command(rest[i:], level) // the command word, or an argument: the name check decides
			return
		}
		s := w.s
		switch {
		case s == "--":
			a.command(rest[i+1:], level)
			return
		case strings.HasPrefix(s, "-") && len(s) > 1:
			skip, ok := a.option(name, spec, s)
			if !ok {
				return
			}
			if skip {
				i++
				if i >= len(rest) {
					return
				}
			}
		case spec.assign && isAssignment(s):
			if dangerousVars[s[:strings.IndexByte(s, '=')]] {
				a.unknown(name, "a variable that changes how commands run ("+s[:strings.IndexByte(s, '=')]+")")
				return
			}
		case pos < spec.pos:
			pos++
		default:
			a.command(rest[i:], level)
			return
		}
	}
}

func isAssignment(s string) bool {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return false
	}
	for j, c := range s[:i] {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || j > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// option reads one option of a wrapper. skip is true when the next word is its
// value. ok is false when the option is not in the spec: the command is
// unknown then, and the reason is recorded.
func (a *analyzer) option(name string, spec *wrapperSpec, s string) (skip, ok bool) {
	opt := s
	attached := false
	// --name=value, and -name=value (the long options of Terraform)
	if i := strings.IndexByte(s, '='); i > 2 {
		opt, attached = s[:i], true
	}
	if why, bad := spec.bad[opt]; bad {
		a.unknown(name, "the option "+opt+": "+why)
		return false, false
	}
	switch {
	case spec.vals[opt]:
		return !attached, true
	case spec.flags[opt] && !attached:
		return false, true
	}
	if !strings.HasPrefix(s, "--") && len(s) > 2 { // -n5, or a cluster such as -En
		if why, bad := spec.bad[s[:2]]; bad {
			a.unknown(name, "the option "+s[:2]+": "+why)
			return false, false
		}
		if spec.vals[s[:2]] {
			return false, true // the value is attached
		}
		for _, c := range s[1:] {
			if !spec.flags["-"+string(c)] {
				a.unknown(name, "the option "+s+" is not known")
				return false, false
			}
		}
		return false, true
	}
	a.unknown(name, "the option "+s+" is not known")
	return false, false
}

// ---- shells and other languages ----

var shells = set("sh", "bash", "dash", "zsh", "ksh", "ash", "mksh")

var interpreters = set("python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "luajit",
	"tclsh", "wish", "R", "Rscript", "julia", "deno", "bun", "pwsh", "powershell", "ssh", "scp", "sftp", "rsync",
	"nc", "ncat", "netcat", "socat", "telnet", "expect", "gawk", "mawk", "busybox", "make", "gmake", "ansible",
	"ansible-playbook", "docker-compose", "vi", "vim", "nano", "emacs", "ed", "ex", "less", "more", "man",
	"screen", "tmux", "script", "chroot", "unshare", "nsenter", "flock", "parallel", "at", "batch", "crontab",
	"su-exec", "gosu", "runuser")

// shell reads `bash -c STRING`. The rules parse STRING again. A shell with no
// -c reads a file or a stream: the program is not visible.
func (a *analyzer) shell(name string, rest []arg, level int) {
	cflag := false
	i := 0
	for ; i < len(rest); i++ {
		w := rest[i]
		if !w.lit {
			a.unknown(name, "an option that the shell expands")
			return
		}
		s := w.s
		if s == "--" {
			i++
			break
		}
		if !strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "+") || s == "-" || s == "+" {
			break
		}
		if s == "-o" || s == "+o" || s == "-O" || s == "+O" {
			i++ // a value follows
			continue
		}
		if strings.HasPrefix(s, "--") {
			continue // --login, --norc, --posix and similar
		}
		for _, c := range s[1:] {
			switch c {
			case 'c':
				cflag = true
			case 's', 'i':
				a.unknown(name, "the shell reads its commands from a stream")
				return
			}
		}
	}
	if !cflag {
		a.unknown(name, "the shell reads its program from a file or a stream")
		return
	}
	if i >= len(rest) || !rest[i].lit {
		a.unknown(name, "the string of -c is not a literal")
		return
	}
	a.text(rest[i].s, level+1)
}
