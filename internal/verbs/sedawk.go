package verbs

import "strings"

// ---- sed ----

// sedProgram reads the options and the script of sed. A script can write a
// file (`w`, `s///w`) or run a command (`e`, `s///e`), so the rules read the
// script with a small parser. A script that the parser does not understand
// makes the command unknown.
func sedProgram(a *analyzer, name string, rest []arg, _ int) {
	var scripts []arg
	haveScript := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.lit {
			// A word that the shell expands: the script, a file, or a value. The
			// rules cannot say which.
			a.unknown(name, "a word that the shell expands")
			return
		}
		s := w.s
		switch {
		case s == "--":
			if !haveScript && i+1 < len(rest) {
				scripts, haveScript = append(scripts, rest[i+1]), true
			}
			i = len(rest)
		case s == "-e" || s == "--expression":
			if i+1 < len(rest) {
				i++
				scripts, haveScript = append(scripts, rest[i]), true
			}
		case strings.HasPrefix(s, "--expression="):
			scripts, haveScript = append(scripts, arg{s: s[len("--expression="):], lit: true}), true
		case s == "-f" || s == "--file" || strings.HasPrefix(s, "--file=") || (strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "--") && strings.Contains(s, "f")):
			a.unknown(name, "the script is in a file")
			return
		case s == "-i" || s == "--in-place" || strings.HasPrefix(s, "--in-place=") || strings.HasPrefix(s, "-i"):
			a.found(name, "-i", Write, true)
		case strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "--") && strings.Contains(s, "i") && !strings.ContainsAny(s, "efl"):
			a.found(name, "-i", Write, false) // a cluster such as -ni
		case s == "-l" || s == "--line-length":
			i++
		case strings.HasPrefix(s, "-"):
		case !haveScript:
			scripts, haveScript = append(scripts, w), true
		}
	}
	for _, sc := range scripts {
		if !sc.lit {
			a.unknown(name, "the script is not a literal")
			return
		}
		switch sedScript(sc.s) {
		case sedWrites:
			a.found(name, "script that writes a file", Write, true)
		case sedUnclear:
			a.unknown(name, "the script of sed is not clear")
			return
		}
	}
}

type sedResult int

const (
	sedReads sedResult = iota
	sedWrites
	sedUnclear
)

// sedScript scans a script. It knows the commands of POSIX sed and of GNU sed
// that are safe, finds `w`, `W` and the `w` flag of `s`, and refuses `e`, the
// `e` flag and everything that it does not know.
func sedScript(s string) sedResult {
	i := 0
	n := len(s)
	// readDelimited reads up to an unescaped delimiter d. It returns the index
	// after d, or -1.
	readDelimited := func(i int, d byte) int {
		for i < n {
			switch s[i] {
			case '\\':
				i += 2
				continue
			case d:
				return i + 1
			}
			i++
		}
		return -1
	}
	toEOL := func(i int) int {
		for i < n && s[i] != '\n' {
			if s[i] == '\\' {
				i++
			}
			i++
		}
		return i
	}
	result := sedReads
	for i < n {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '{' || c == '}' || c == '!':
			i++
			continue
		case c >= '0' && c <= '9' || c == '$' || c == ',' || c == '~' || c == '+':
			i++
			continue
		case c == '/' || c == '\\': // an address with a regular expression
			d := byte('/')
			if c == '\\' {
				if i+1 >= n {
					return sedUnclear
				}
				i++
				d = s[i]
			}
			i = readDelimited(i+1, d)
			if i < 0 {
				return sedUnclear
			}
			for i < n && (s[i] == 'I' || s[i] == 'M') {
				i++
			}
			continue
		}
		// a command
		i++
		switch c {
		case 's':
			if i >= n {
				return sedUnclear
			}
			d := s[i]
			if d == '\n' || d == '\\' {
				return sedUnclear
			}
			if i = readDelimited(i+1, d); i < 0 {
				return sedUnclear
			}
			if i = readDelimited(i, d); i < 0 {
				return sedUnclear
			}
			for i < n && s[i] != ';' && s[i] != '\n' && s[i] != '}' && s[i] != ' ' {
				switch s[i] {
				case 'w':
					result = sedWrites
					i = toEOL(i)
					continue
				case 'e':
					return sedUnclear
				case 'g', 'p', 'i', 'I', 'm', 'M', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				default:
					return sedUnclear
				}
				i++
			}
		case 'y':
			if i >= n {
				return sedUnclear
			}
			d := s[i]
			if i = readDelimited(i+1, d); i < 0 {
				return sedUnclear
			}
			if i = readDelimited(i, d); i < 0 {
				return sedUnclear
			}
		case 'w', 'W':
			result = sedWrites
			i = toEOL(i)
		case 'e':
			return sedUnclear
		case 'r', 'R', 'a', 'i', 'c':
			i = toEOL(i)
		case ':', 'b', 't', 'T':
			for i < n && s[i] != ';' && s[i] != '\n' && s[i] != '}' {
				i++
			}
		case 'l', 'L', 'q', 'Q':
			for i < n && s[i] >= '0' && s[i] <= '9' {
				i++
			}
		case 'n', 'N', 'p', 'P', 'd', 'D', 'h', 'H', 'g', 'G', 'x', '=', 'z', 'F':
		case '#':
			i = toEOL(i)
		default:
			return sedUnclear
		}
	}
	return result
}

// ---- awk ----

// awkProgram reads the options and the program text of awk. Its program can run
// a command (`system`, a pipe), write a file (`>`), or read one (`getline`).
// The rules say `read` only for a literal program with none of these.
func awkProgram(a *analyzer, name string, rest []arg, _ int) {
	var prog *arg
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.lit {
			if prog == nil {
				prog = &rest[i]
			}
			continue
		}
		s := w.s
		switch {
		case s == "--":
			if prog == nil && i+1 < len(rest) {
				prog = &rest[i+1]
			}
			i = len(rest)
		case s == "-F" || s == "-v":
			i++
		case strings.HasPrefix(s, "-F") || strings.HasPrefix(s, "-v"):
		case strings.HasPrefix(s, "-"):
			a.unknown(name, "the option "+s+" is not known")
			return
		case prog == nil:
			prog = &rest[i]
		}
	}
	if prog == nil {
		return
	}
	if !prog.lit {
		a.unknown(name, "the program of awk is not a literal")
		return
	}
	for _, bad := range []string{"system", "getline", "|", ">", "ENVIRON", "fflush", "close", "@include", "@load"} {
		if strings.Contains(prog.s, bad) {
			a.unknown(name, "the program of awk can run a command or use a file ("+bad+")")
			return
		}
	}
}
