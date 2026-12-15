package verbs

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReason(t *testing.T) {
	cases := []struct {
		command  string
		declared Class
		want     string
	}{
		{"kubectl delete pod x", Read, "declared read, but kubectl delete writes"},
		{"kubectl delete pod x", Write, ""},
		{"kubectl delete namespace x", Read, "declared read, but kubectl delete is irreversible"},
		{"kubectl delete namespace x", Write, "declared write, but kubectl delete is irreversible"},
		{"kubectl delete namespace x", Irreversible, ""},
		{"rm -rf /x", Write, "declared write, but rm is irreversible"},
		{"rm x", Irreversible, ""},
		{"echo hi > file", Read, ""},        // a likely write is not sure: the file system is read-only anyway
		{"curl -o out https://x", Read, ""}, // the same
		{"curl -d x https://x", Read, "declared read, but curl with data writes"},
		{"ls && kubectl apply -f x", Read, "declared read, but kubectl apply writes"},
		{"ls; rm a; kubectl delete pod x", Read, "declared read, but rm is irreversible"}, // the first sure finding
		{"python -c 'x'", Read, ""},                                                       // unknown: no rejection
		{"ls", Read, ""},
	}
	for _, c := range cases {
		if got := Analyze(c.command, nil).Reason(c.declared); got != c.want {
			t.Errorf("%q declared %s: %q, want %q", c.command, c.declared, got, c.want)
		}
	}
}

func TestFindingsOrderAndUnknownReason(t *testing.T) {
	r := Analyze("ls; touch a; python x.py; rm b", nil)
	if r.Classified || r.Class != Irreversible || len(r.Findings) != 3 {
		t.Fatalf("%+v", r)
	}
	if r.Findings[0].Text() != "touch" || !r.Findings[1].Unknown || r.Findings[1].Program != "python" || r.Findings[2].Text() != "rm" {
		t.Errorf("%+v", r.Findings)
	}
	if f, ok := r.FirstUnknown(); !ok || f.Program != "python" || f.Why == "" {
		t.Errorf("%+v", f)
	}
}

func TestLimits(t *testing.T) {
	deep := "echo " + strings.Repeat("$(echo ", 30) + "x" + strings.Repeat(")", 30)
	many := strings.Repeat("ls; ", 150)
	nested := "ls"
	for i := 0; i < 6; i++ {
		nested = fmt.Sprintf("bash -c %q", nested)
	}
	long := "echo " + strings.Repeat("a", 7000)
	for name, cmd := range map[string]string{"deep": deep, "many commands": many, "nested shells": nested} {
		r := Analyze(cmd, nil)
		if r.Classified {
			t.Errorf("%s: classified", name)
		}
	}
	// A long text (the protocol allows 2000 characters) is parsed once, and is fine.
	if r := Analyze(long, nil); !r.Classified || r.Class != Read {
		t.Errorf("a long echo: %+v", r)
	}
	// The deepest nesting that the protocol allows (2000 characters) ends fast.
	start := time.Now()
	for _, cmd := range []string{strings.Repeat("(", 900) + "ls" + strings.Repeat(")", 900),
		strings.Repeat("{ ", 600) + "ls" + strings.Repeat("; }", 600), strings.Repeat("`", 1000)} {
		if r := Analyze(cmd, nil); r.Classified && len(cmd) > 100 && cmd[0] != '`' {
			t.Errorf("a command nested 600 deep is classified: %.20q", cmd)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("deep nesting took %v", d)
	}
	// A string that the parser refuses.
	for _, bad := range []string{"ls (", "if", "echo 'x", "ls &&&& x"} {
		r := Analyze(bad, nil)
		if r.Classified {
			t.Errorf("%q: classified", bad)
		}
	}
	// Empty and white space.
	for _, e := range []string{"", "   ", "\n"} {
		if r := Analyze(e, nil); r.Class != Read || !r.Classified {
			t.Errorf("%q: %+v", e, r)
		}
	}
}

func TestAlwaysAskMatching(t *testing.T) {
	cases := []struct {
		command string
		entries []string
		want    []string
	}{
		{"terraform apply", []string{"terraform apply"}, []string{"terraform apply"}},
		{"terraform -chdir=infra apply -auto-approve", []string{"terraform apply"}, []string{"terraform apply"}},
		{"terraform plan", []string{"terraform apply"}, nil},
		{"terraform", []string{"terraform apply"}, nil},
		{"cd x && terraform apply", []string{"terraform apply"}, []string{"terraform apply"}},
		{"bash -c 'terraform apply'", []string{"terraform apply"}, []string{"terraform apply"}},
		{"sudo terraform apply", []string{"terraform apply"}, []string{"sudo", "terraform apply"}},
		{"env X=1 terraform apply", []string{"terraform apply"}, []string{"terraform apply"}},
		{"terraform $X", []string{"terraform apply"}, []string{"terraform apply"}}, // could be apply
		{"echo terraform apply", []string{"terraform apply"}, nil},                 // an argument of echo
		{"kubectl -n web delete pod x", []string{"kubectl delete"}, []string{"kubectl delete"}},
		{"unknownprog deploy now", []string{"unknownprog deploy"}, []string{"unknownprog deploy"}},
		{"ls", []string{"", "   "}, nil}, // empty entries do nothing
		{"reboot", nil, []string{"reboot"}},
		{"sudo", nil, []string{"sudo"}},
	}
	for _, c := range cases {
		got := Analyze(c.command, c.entries).AlwaysAsk
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q with %v: %v, want %v", c.command, c.entries, got, c.want)
		}
	}
}

// A write that is put inside any construct stays a write, or becomes unknown.
// It never becomes a classified read.
func TestMetamorphic(t *testing.T) {
	writes := []string{
		"rm x", "touch f", "mkdir d", "kubectl delete pod x", "git push", "kill 1", "chmod 600 f", "cp a b",
		"mv a b", "systemctl restart x", "docker rm x", "tee /etc/f", "sed -i s/a/b/ f", "curl -X POST http://u",
		"kubectl apply -f x", "git commit -m x", "helm install a b", "terraform apply", "find . -delete",
		"dd if=a of=b", "pkill x", "tar xf a", "hostname z",
	}
	templates := []string{
		"{W}", "true && {W}", "false || {W}", "{W} | cat", "cat | {W}", "( {W} )", "{ {W}; }", "echo $( {W} )",
		"echo `{W}`", "bash -c '{W}'", `sh -c "{W}"`, "sudo {W}", "env A=1 {W}", "nice {W}", "timeout 5 {W}",
		"xargs {W}", "/usr/bin/{W}", "command {W}", "if true; then {W}; fi", "for i in 1; do {W}; done",
		"while false; do {W}; done", "f() { {W}; }; f", "{W} &", "nohup {W}", "time {W}", "exec {W}",
		"ls <( {W} )", "cat <<EOF\n$( {W} )\nEOF", "x=$( {W} )", "case a in a) {W};; esac", "! {W}",
		"{W} 2>&1", "{W} </dev/null", "ls; {W}; ls", "echo a | {W} | cat", "stdbuf -oL {W}", "setsid {W}",
		"env -i {W}", "ionice -c 3 {W}", "bash -c 'bash -c \"{W}\"'", "watch {W}", "nice -n 5 timeout 9 {W}",
	}
	n := 0
	for _, w := range writes {
		for _, tp := range templates {
			cmd := strings.ReplaceAll(tp, "{W}", w)
			n++
			r := Analyze(cmd, nil)
			if r.Classified && r.Class < Write {
				t.Errorf("%q: a classified read: %+v", cmd, r)
			}
		}
	}
	if n < 800 {
		t.Fatalf("only %d combinations", n)
	}
}

// The first sure write must give a rejection for a command declared read, in
// all these forms.
func TestMetamorphicRejection(t *testing.T) {
	for _, tp := range []string{"{W}", "ls && {W}", "( {W} )", "bash -c '{W}'", "sudo {W}", "env A=1 {W}", "xargs {W}", "echo $( {W} )", "/usr/bin/{W}"} {
		cmd := strings.ReplaceAll(tp, "{W}", "kubectl delete pod x")
		if got := Analyze(cmd, nil).Reason(Read); got != "declared read, but kubectl delete writes" {
			t.Errorf("%q: %q", cmd, got)
		}
	}
}

func FuzzAnalyze(f *testing.F) {
	raw, err := os.ReadFile("../../testdata/vectors/verbs.json")
	if err == nil {
		var c corpus
		if json.Unmarshal(raw, &c) == nil {
			for _, tc := range c.Cases {
				f.Add(tc.Command)
			}
		}
	}
	f.Add("")
	f.Add(strings.Repeat("$(", 50))
	f.Add("a=$(b=$(c=$(d)))")
	f.Fuzz(func(t *testing.T, cmd string) {
		start := time.Now()
		r := Analyze(cmd, []string{"x y"})
		if d := time.Since(start); d > time.Second {
			t.Fatalf("took %v for %q", d, cmd)
		}
		for _, fd := range r.Findings {
			if fd.Unknown && r.Classified {
				t.Fatalf("an unknown finding in a classified result: %q", cmd)
			}
			if !fd.Unknown && fd.Class > r.Class {
				t.Fatalf("a finding above the class: %q", cmd)
			}
		}
		if r.Class > Read && !hasKnown(r) {
			t.Fatalf("a class with no finding: %q", cmd)
		}
		_ = r.Reason(Read)
	})
}

func hasKnown(r *Result) bool {
	for _, f := range r.Findings {
		if !f.Unknown {
			return true
		}
	}
	return false
}

// `hash -p` sets the path of a program, and `mapfile -C` runs a callback. The rules cannot read
// them. The other uses of the two builtins are not a problem.
func TestHashAndMapfile(t *testing.T) {
	for _, c := range []struct {
		command string
		why     string // "": the rules can read the command
	}{
		{"hash", ""},
		{"hash -r", ""},
		{"hash ls", ""},
		{"hash -p /tmp/ls ls", "it can set the path of a program"},
		{"hash $name", "it can set the path of a program"},
		{"mapfile -t lines < file", ""},
		{"mapfile -C callback -c 1 lines", "it runs a callback"},
		{"readarray -tC callback lines", "it runs a callback"},
	} {
		r := Analyze(c.command, nil)
		f, unknown := r.FirstUnknown()
		if c.why == "" && (unknown || !r.Classified) {
			t.Errorf("%q: %+v", c.command, f)
		}
		if c.why != "" && (!unknown || f.Why != c.why) {
			t.Errorf("%q: %+v, want the reason %q", c.command, f, c.why)
		}
	}
}
