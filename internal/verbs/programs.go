package verbs

import (
	"strings"
)

type progFn func(a *analyzer, name string, rest []arg, level int)

var programs map[string]progFn

// optRule says that an option of a program changes what it does.
type optRule struct {
	shorts string   // letters of short options
	longs  []string // long options, with the dashes
	class  Class    // the class of the program with this option
	unk    string   // if set, the program is unknown, with this reason
	verb   string   // the text of the finding
}

// matchOpt looks for the options of a rule in the arguments before `--`. found
// is true when an option may match. sure is true when it matches exactly: a
// short option of its own, or the full long option. A cluster of short options
// (`-sSo`) or an abbreviation of a long option (`--out`) is not sure: GNU
// programs accept both, and the rules must not miss them.
func matchOpt(rest []arg, r optRule) (found, sure bool) {
	for _, w := range rest {
		if !w.lit {
			continue
		}
		s := w.s
		if s == "--" {
			break
		}
		switch {
		case strings.HasPrefix(s, "--"):
			name := s
			if i := strings.IndexByte(s, '='); i > 0 {
				name = s[:i]
			}
			for _, l := range r.longs {
				if name == l {
					return true, true
				}
				if len(name) > 2 && strings.HasPrefix(l, name) {
					found = true
				}
			}
		case strings.HasPrefix(s, "-") && len(s) > 1:
			letters := s[1:]
			if len(letters) == 1 && strings.Contains(r.shorts, letters) {
				return true, true
			}
			if strings.ContainsAny(letters, r.shorts) && r.shorts != "" {
				found = true
			}
		}
	}
	return found, false
}

// readOnly makes the rule of a program that only reads, unless an option says
// otherwise.
func readOnly(rules ...optRule) progFn {
	return func(a *analyzer, name string, rest []arg, _ int) {
		for _, r := range rules {
			found, sure := matchOpt(rest, r)
			switch {
			case !found:
			case r.unk != "":
				a.unknown(name, r.unk)
				return
			default:
				v := r.verb
				if v == "" && len(r.longs) > 0 {
					v = r.longs[0]
				}
				a.found(name, v, r.class, sure)
			}
		}
	}
}

// always makes the rule of a program that always has this class.
func always(c Class) progFn {
	return func(a *analyzer, name string, _ []arg, _ int) { a.found(name, "", c, true) }
}

// positionals returns the words that are not options, up to `--`.
func positionals(rest []arg) []arg {
	var out []arg
	after := false
	for _, w := range rest {
		switch {
		case after:
			out = append(out, w)
		case w.lit && w.s == "--":
			after = true
		case w.lit && strings.HasPrefix(w.s, "-") && len(w.s) > 1:
		default:
			out = append(out, w)
		}
	}
	return out
}

func init() {
	programs = map[string]progFn{}
	for _, n := range []string{"ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "cut", "tr", "diff", "cmp",
		"jq", "nl", "tac", "rev", "basename", "dirname", "realpath", "readlink", "stat", "md5sum", "sha1sum",
		"sha224sum", "sha256sum", "sha384sum", "sha512sum", "b2sum", "cksum", "pwd", "id", "whoami", "groups",
		"logname", "uname", "uptime", "free", "df", "du", "ps", "pgrep", "which", "whereis", "printenv", "lsblk",
		"column", "top", "lsof", "nproc", "arch", "tty", "sleep", "seq", "expr", "factor", "numfmt", "fold", "fmt",
		"paste", "join", "comm", "expand", "unexpand", "od", "hexdump", "xxd", "strings", "nm", "ldd", "getent",
		"locale", "lscpu", "lsmod", "lspci", "lsusb", "vmstat", "iostat", "mpstat", "w", "who", "last", "pidof"} {
		programs[n] = readOnly()
	}
	programs["sort"] = readOnly(
		optRule{shorts: "o", longs: []string{"--output"}, class: Write, verb: "-o"},
		optRule{longs: []string{"--compress-program"}, unk: "it runs a program to compress"})
	programs["dmesg"] = readOnly(optRule{shorts: "cCDEn", longs: []string{"--clear", "--read-clear", "--console-off", "--console-on", "--console-level"}, class: Write, verb: "-c"})
	programs["file"] = readOnly(optRule{shorts: "C", longs: []string{"--compile"}, class: Write, verb: "-C"})
	programs["ss"] = readOnly(optRule{shorts: "K", longs: []string{"--kill"}, class: Write, verb: "-K"})
	programs["journalctl"] = readOnly(optRule{longs: []string{"--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush", "--sync", "--relinquish-var", "--smart-relinquish-var", "--setup-keys", "--update-catalog", "--cursor-file"}, class: Write, verb: "--vacuum"})

	// programs that write
	for _, n := range []string{"rmdir", "mv", "cp", "mkdir", "touch", "chmod", "chown", "chgrp", "ln", "install",
		"truncate", "mkfifo", "mknod", "chattr", "mount", "umount", "swapon", "swapoff", "patch", "pkill", "killall", "skill"} {
		programs[n] = always(Write)
	}
	programs["rm"] = always(Irreversible)
	programs["shred"] = always(Irreversible)
	programs["unlink"] = always(Irreversible)

	programs["uniq"] = func(a *analyzer, name string, rest []arg, _ int) {
		if len(positionals(rest)) >= 2 { // the second word is an output file
			a.found(name, "with an output file", Write, true)
		}
	}
	programs["date"] = func(a *analyzer, name string, rest []arg, _ int) {
		if f, sure := matchOpt(rest, optRule{shorts: "s", longs: []string{"--set"}}); f {
			a.found(name, "-s", Write, sure)
			return
		}
		for _, w := range positionals(rest) {
			if !w.lit || !strings.HasPrefix(w.s, "+") { // a time to set
				a.found(name, "sets the time", Write, true)
			}
		}
	}
	programs["hostname"] = func(a *analyzer, name string, rest []arg, _ int) {
		if len(positionals(rest)) > 0 {
			a.found(name, "sets the name", Write, true)
		}
		if f, sure := matchOpt(rest, optRule{shorts: "F", longs: []string{"--file"}}); f {
			a.found(name, "-F", Write, sure)
		}
	}
	programs["dd"] = func(a *analyzer, name string, rest []arg, _ int) {
		for _, w := range rest {
			if v, ok := strings.CutPrefix(w.s, "of="); ok {
				switch {
				case !w.lit:
					a.unknown(name, "an output that the shell expands")
				case !harmlessTarget(v):
					a.found(name, "of=", Write, true)
				}
			}
		}
	}
	programs["tee"] = func(a *analyzer, name string, rest []arg, _ int) {
		for _, w := range positionals(rest) {
			switch {
			case !w.lit:
				a.unknown(name, "an output that the shell expands")
			case !harmlessTarget(w.s):
				a.found(name, "to a file", Write, true)
			}
		}
	}
	programs["find"] = findProgram
	programs["sed"] = sedProgram
	programs["awk"] = awkProgram
	programs["curl"] = curlProgram
	programs["tar"] = tarProgram
	programs["su"] = suProgram
	programs["watch"] = watchProgram
	programs["service"] = serviceProgram
	for n, spec := range verbPrograms {
		spec := spec
		programs[n] = func(a *analyzer, name string, rest []arg, _ int) { a.verb(name, spec, rest) }
	}
}

// ---- find ----

func findProgram(a *analyzer, name string, rest []arg, level int) {
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.lit {
			continue
		}
		switch w.s {
		case "-delete":
			a.found(name, "-delete", Irreversible, true)
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			a.found(name, w.s, Write, true)
		case "-exec", "-execdir", "-ok", "-okdir":
			j := i + 1
			for j < len(rest) && !(rest[j].lit && (rest[j].s == ";" || rest[j].s == "+")) {
				j++
			}
			a.command(rest[i+1:j], level)
			i = j
		}
	}
}

// ---- curl ----

func curlProgram(a *analyzer, name string, rest []arg, _ int) {
	data := optRule{shorts: "dFT", longs: []string{"--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--form", "--form-string", "--upload-file", "--json"}}
	files := optRule{shorts: "oOJcD", longs: []string{"--output", "--remote-name", "--remote-name-all", "--remote-header-name", "--cookie-jar", "--dump-header", "--create-dirs", "--trace", "--trace-ascii", "--stderr", "--libcurl", "--output-dir"}}
	cfg := optRule{shorts: "K", longs: []string{"--config"}}
	if f, _ := matchOpt(rest, cfg); f {
		a.unknown(name, "a config file can add any option")
		return
	}
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		s := w.s
		var method string
		var have bool
		switch {
		case !w.lit:
			continue
		case s == "-X" || s == "--request":
			if i+1 < len(rest) {
				i++
				if !rest[i].lit {
					a.unknown(name, "a method that the shell expands")
					return
				}
				method, have = rest[i].s, true
			}
		case strings.HasPrefix(s, "-X") && !strings.HasPrefix(s, "--"):
			method, have = s[2:], true
		case strings.HasPrefix(s, "--request="):
			method, have = s[len("--request="):], true
		}
		if have {
			switch strings.ToUpper(method) {
			case "GET", "HEAD", "OPTIONS":
			default:
				a.found(name, "-X "+method, Write, true)
			}
		}
	}
	if f, sure := matchOpt(rest, data); f {
		a.found(name, "with data", Write, sure)
	}
	if f, _ := matchOpt(rest, files); f {
		a.found(name, "that saves a file", Write, false)
	}
}

// ---- tar ----

func tarProgram(a *analyzer, name string, rest []arg, _ int) {
	var x, c, t, other bool
	toStdout := false
	for i, w := range rest {
		if !w.lit {
			a.unknown(name, "an option that the shell expands")
			return
		}
		s := w.s
		switch {
		case strings.HasPrefix(s, "--"):
			opt := s
			if j := strings.IndexByte(s, '='); j > 0 {
				opt = s[:j]
			}
			switch opt {
			case "--extract", "--get", "--delete":
				x = true
			case "--create":
				c = true
			case "--list":
				t = true
			case "--append", "--update", "--catenate", "--concatenate":
				x = true
			case "--file":
				if s == "--file=-" {
					toStdout = true
				}
			case "--to-command", "--checkpoint-action", "--use-compress-program", "--rsh-command", "--info-script", "--new-volume-script":
				a.unknown(name, "the option "+opt+" runs a program")
				return
			}
		case strings.HasPrefix(s, "-") || (i == 0 && s != ""):
			letters := strings.TrimPrefix(s, "-")
			for _, ch := range letters {
				switch ch {
				case 'x', 'r', 'u', 'A':
					x = true
				case 'c':
					c = true
				case 't':
					t = true
				case 'I':
					a.unknown(name, "the option -I runs a program")
					return
				}
			}
			if strings.HasSuffix(letters, "f-") || s == "-f-" {
				toStdout = true
			}
		case s == "-":
			toStdout = true
		default:
			other = other || false
		}
		if s == "-" && i > 0 {
			toStdout = true
		}
	}
	switch {
	case x:
		a.found(name, "extracts or changes an archive", Write, true)
	case c && !toStdout:
		a.found(name, "creates a file", Write, true)
	case c || t:
	default:
		a.unknown(name, "the mode of tar is not clear")
	}
}

// ---- su and watch ----

func suProgram(a *analyzer, name string, rest []arg, level int) {
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if w.lit && (w.s == "-c" || w.s == "--command") && i+1 < len(rest) && rest[i+1].lit {
			a.text(rest[i+1].s, level+1)
			return
		}
		if w.lit && strings.HasPrefix(w.s, "--command=") {
			a.text(strings.TrimPrefix(w.s, "--command="), level+1)
			return
		}
	}
	a.unknown(name, "it starts a shell")
}

// watch runs its words as `sh -c`: the rules read them as a text.
func watchProgram(a *analyzer, name string, rest []arg, level int) {
	spec := &wrapperSpec{flags: set("-d", "-t", "-b", "-e", "-g", "-c", "-p", "-q", "-x", "--differences", "--no-title", "--beep", "--errexit", "--chgexit", "--color", "--precise", "--equexit", "--no-wrap"),
		vals: set("-n", "--interval", "-w")}
	i := 0
	for ; i < len(rest); i++ {
		w := rest[i]
		if !w.lit || !strings.HasPrefix(w.s, "-") {
			break
		}
		skip, ok := a.option(name, spec, w.s)
		if !ok {
			return
		}
		if skip {
			i++
		}
	}
	var parts []string
	for _, w := range rest[min(i, len(rest)):] {
		if !w.lit {
			a.unknown(name, "a word that the shell expands")
			return
		}
		parts = append(parts, w.s)
	}
	if len(parts) == 0 {
		return
	}
	a.text(strings.Join(parts, " "), level+1)
}

// ---- service ----

func serviceProgram(a *analyzer, name string, rest []arg, _ int) {
	pos := positionals(rest)
	if len(rest) == 1 && rest[0].lit && rest[0].s == "--status-all" {
		return
	}
	if len(pos) < 2 || !pos[1].lit {
		a.unknown(name, "the action of service is not clear")
		return
	}
	switch pos[1].s {
	case "status":
	case "start", "stop", "restart", "reload", "force-reload", "try-restart", "condrestart":
		a.found(name, pos[1].s, Write, true)
	default:
		a.unknown(name, "the action "+pos[1].s+" has no rule")
	}
}
