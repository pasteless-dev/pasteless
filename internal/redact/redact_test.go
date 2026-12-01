package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTheRulesCompile(t *testing.T) {
	once.Do(load) // a rule that does not compile panics here
	if len(upstreamRules) < 200 || upstreamVersion == "" {
		t.Errorf("%d rules of gitleaks %q", len(upstreamRules), upstreamVersion)
	}
	if len(rules) != len(upstreamRules)+len(ourRules) {
		t.Errorf("%d rules", len(rules))
	}
	ids := map[string]bool{}
	for _, r := range rules {
		if ids[r.id] {
			t.Errorf("the rule %s is twice", r.id)
		}
		ids[r.id] = true
		if r.re.NumSubexp() < r.group {
			t.Errorf("%s: the group %d is not in the expression", r.id, r.group)
		}
	}
}

func TestTheCorpus(t *testing.T) {
	for _, c := range corpus() {
		out, found, err := Redact([]byte(c.text))
		if err != nil {
			t.Fatal(err)
		}
		var leaked []string
		for _, s := range c.secrets {
			if bytes.Contains(out, []byte(s)) {
				leaked = append(leaked, s[:min(len(s), 12)])
			}
		}
		if c.miss {
			if len(leaked) == 0 {
				t.Errorf("%s: a known miss is now found: remove the mark", c.name)
			}
		} else if len(leaked) > 0 {
			t.Errorf("%s: %v is still in %q (rules %v)", c.name, leaked, out, found)
		}
		for _, b := range c.benign {
			if !bytes.Contains(out, []byte(b)) {
				t.Errorf("%s: %q was lost: %q", c.name, b, out)
			}
		}
		// "PASS: test_login" has the name of a key and a value: a known false positive of kv-secret.
		if len(c.secrets) == 0 && c.name != "looks_like_secrets" && (len(found) != 0 || !bytes.Equal(out, []byte(c.text))) {
			t.Errorf("%s: a text with no secret changed: %v", c.name, found)
		}
	}
}

func TestRedactReplacesEveryPlaceOfAValue(t *testing.T) {
	// The longest value goes first, and a value is replaced where no rule matches it.
	in := "password=correcthorse12\nwe saw correcthorse12 again\nbearer correcthorse12-and-more\n"
	out, found, err := Redact([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if want := "password=" + Mark + "\nwe saw " + Mark + " again\nbearer " + Mark + "\n"; string(out) != want {
		t.Errorf("%q", out)
	}
	if !slices.Equal(found, []string{"bearer", "kv-secret"}) {
		t.Errorf("rules %v", found)
	}
}

func TestAllowlists(t *testing.T) {
	for name, in := range map[string]string{
		"a variable":       "password=${DB_PASSWORD}\npassword=$DB_PASSWORD\npassword={{ db_pass }}\n",
		"a placeholder":    "api_key=xxxxxxxx\nsecret=aaaaaaaa\n",
		"a number or path": "password=12345678\ntoken=/etc/app/token\nkey=~/key\n",
		"a boolean":        "secret_key=true\npassword=false\n",
		"the AWS example":  "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
	} {
		if out, found, _ := Redact([]byte(in)); !bytes.Equal(out, []byte(in)) {
			t.Errorf("%s: %q was changed (rules %v)", name, in, found)
		}
	}
}

func TestACleanTextAndALongOne(t *testing.T) {
	in := []byte("total 4\ndrwxr-xr-x 2 u u 4096 Dec 1 .\nverbose=true\nworkers=8\n")
	if out, found, err := Redact(in); err != nil || !bytes.Equal(out, in) || found != nil {
		t.Errorf("%q %v %v", out, found, err)
	}
	if out, _, err := Redact(nil); err != nil || len(out) != 0 {
		t.Errorf("an empty text: %q %v", out, err)
	}
	if out, _, err := Redact(make([]byte, MaxText+1)); !errors.Is(err, ErrCannotTell) || out != nil {
		t.Errorf("a text that is too long: %v", err)
	}
}

func TestEntropy(t *testing.T) {
	for s, want := range map[string]float64{"": 0, "aaaa": 0, "abcd": 2, "aabb": 1} {
		if got := entropy(s); got != want {
			t.Errorf("entropy(%q) = %v, want %v", s, got, want)
		}
	}
}

// The line is what the allowlists with the target "line" read.
func TestLineOf(t *testing.T) {
	text := "one\ntwo password=x three\nfour\n"
	start := strings.Index(text, "password")
	if got := lineOf(text, start, start+10); got != "two password=x three" {
		t.Errorf("%q", got)
	}
	if got := lineOf("a\nb", 2, 3); got != "b" {
		t.Errorf("the last line: %q", got)
	}
}

func BenchmarkRedact16KiB(b *testing.B) {
	text := []byte(strings.Repeat("drwxr-xr-x 2 user user 4096 Dec  1 12:00 some-file-name.txt token=abc\n", 16<<10/70))
	b.SetBytes(int64(len(text)))
	for range b.N {
		Redact(text)
	}
}

// The oracle: where gitleaks is installed at the version of the rules, our engine, with the rules
// of gitleaks alone, must find the secrets that gitleaks finds, and no others. The CI installs it
// (REDACT_ORACLE=1). Where it is not the same version, the test skips.
func TestAgainstGitleaks(t *testing.T) {
	path, err := exec.LookPath("gitleaks")
	if err != nil {
		if os.Getenv("REDACT_ORACLE") != "" {
			t.Fatal("REDACT_ORACLE is set, and there is no gitleaks")
		}
		t.Skip("no gitleaks in PATH")
	}
	if os.Getenv("REDACT_ORACLE") == "" {
		t.Skip("REDACT_ORACLE is not set: the version of gitleaks in PATH may not be " + upstreamVersion)
	}
	read := []string{"detect", "--pipe"}
	if exec.Command(path, "stdin", "--help").Run() == nil {
		read = []string{"stdin"}
	}
	once.Do(load)
	upstream := rules[:len(upstreamRules)]
	dir := t.TempDir()
	total := 0
	for _, c := range corpus() {
		report := filepath.Join(dir, c.name+".json")
		cmd := exec.Command(path, append(read, "--no-banner", "-l", "error", "--exit-code", "0",
			"--report-format", "json", "--report-path", report)...)
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(c.text)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", c.name, err, out)
		}
		var theirs []string
		if b, err := os.ReadFile(report); err == nil && len(bytes.TrimSpace(b)) > 0 {
			var f []struct{ Secret, RuleID string }
			if err := json.Unmarshal(b, &f); err != nil {
				t.Fatal(err)
			}
			for _, x := range f {
				theirs = append(theirs, x.Secret)
			}
		}
		ours, _, _ := scan(c.text, upstream)
		slices.Sort(theirs)
		slices.Sort(ours)
		theirs, ours = slices.Compact(theirs), slices.Compact(ours)
		total += len(theirs)
		if !slices.Equal(theirs, ours) {
			t.Errorf("%s:\n  gitleaks: %q\n  ours:     %q", c.name, theirs, ours)
		}
	}
	if total < 8 {
		t.Errorf("gitleaks found %d secrets in the corpus: the test checks too little", total)
	}
	t.Logf("gitleaks and the engine agree on %d secrets", total)
}

func TestEncodedSecrets(t *testing.T) {
	enc := b64enc("hunter22-secret-value")
	for name, tc := range map[string]struct{ in, want string }{
		"a value after a key":     {"password: " + enc + "\nnext\n", "password: " + Mark + "\nnext\n"},
		"two parts":               {b64enc("token=aaaa1111bbbb") + " and " + hexenc("password=cccc2222dddd") + "\n", Mark + " and " + Mark + "\n"},
		"a part inside a part":    {b64enc("x " + hexenc("password=eeee3333ffff") + " y"), Mark},
		"base64url":               {"v=" + base64.RawURLEncoding.EncodeToString([]byte("password=??>>??>>")), "v=" + Mark},
		"words that are not data": {"internationalization-configuration and 0123456789abcdef0123456789abcdefg\n", "internationalization-configuration and 0123456789abcdef0123456789abcdefg\n"},
		"a part that is binary":   {base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}) + "\n", base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}) + "\n"},
	} {
		out, _, err := Redact([]byte(tc.in))
		if err != nil || string(out) != tc.want {
			t.Errorf("%s:\n  in   %q\n  got  %q\n  want %q (%v)", name, tc.in, out, tc.want, err)
		}
	}
}

func TestReplaceRanges(t *testing.T) {
	for _, tc := range []struct {
		in     string
		ranges [][2]int
		want   string
	}{
		{"abcdefghij", nil, "abcdefghij"},
		{"abcdefghij", [][2]int{{2, 4}}, "ab" + Mark + "efghij"},
		{"abcdefghij", [][2]int{{6, 8}, {2, 4}}, "ab" + Mark + "ef" + Mark + "ij"},
		{"abcdefghij", [][2]int{{2, 5}, {4, 7}, {7, 8}}, "ab" + Mark + "ij"},
		{"abcdefghij", [][2]int{{0, 10}}, Mark},
	} {
		if got := string(replaceRanges([]byte(tc.in), tc.ranges)); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.ranges, got, tc.want)
		}
	}
}

func TestPercentAndUnicode(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"plain text before the escape goes too": {"password=p%40ssword%21 done\n", "password=" + Mark + " done\n"},
		"unicode escape, two backslashes":       {`{"token": "\\u0067\\u0068\\u0070\\u005f` + "aB3dE5gH7jaB3dE5gH7jaB3dE5gH7jKl9mNo" + `"}`, `{"token": "` + Mark + `"}`},
		"not an escape":                         {"100% sure, 50%\\ndone \\u12 \\uZZZZ\n", "100% sure, 50%\\ndone \\u12 \\uZZZZ\n"},
		"a control character in an escape":      {"a%00b%01c password=hunter22secret\n", "a%00b%01c password=" + Mark + "\n"},
	} {
		out, _, err := Redact([]byte(tc.in))
		if err != nil || string(out) != tc.want {
			t.Errorf("%s:\n  in   %q\n  got  %q\n  want %q (%v)", name, tc.in, out, tc.want, err)
		}
	}
	for in, want := range map[string]string{
		"a%20b%2Fc": "a b/c", "%41": "A", "100%": "100%", "%zz": "%zz", "%00": "", "%7f": "", "x%C3%A9": "",
	} {
		if got := decodePercent(in); got != want {
			t.Errorf("decodePercent(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		`\u0041\u0042`: "AB", `\\u0041`: "A", "U+0041 U+0042 ": "AB", "U+0041": "A", `\U0041`: "A", `\u00e9`: "é",
	} {
		if got := decodeUnicode(in); got != want {
			t.Errorf("decodeUnicode(%q) = %q, want %q", in, got, want)
		}
	}
}
