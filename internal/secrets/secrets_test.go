package secrets

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScanProject(t *testing.T) {
	d := t.TempDir()
	for _, f := range []string{
		".env", "a/b/c/.env.local", "x.tfvars", "infra/terraform.tfstate", "infra/terraform.tfstate.backup", ".envrc",
		// not secrets: they are meant to be read
		".env.example", "a/.env.sample", "README.md",
		// not looked at
		"node_modules/pkg/.env", ".git/.env",
		// the depth: 6 directories below the working directory
		"d1/d2/d3/d4/d5/d6/.env.six", "d1/d2/d3/d4/d5/d6/d7/.env.seven",
	} {
		write(t, filepath.Join(d, f), "x")
	}
	// A link to a directory is not followed.
	os.Symlink(filepath.Join(d, "a"), filepath.Join(d, "link"))
	got, truncated := ScanProject(d)
	if truncated {
		t.Error("truncated")
	}
	var rel []string
	for _, g := range got {
		r, _ := filepath.Rel(d, g)
		rel = append(rel, r)
	}
	slices.Sort(rel)
	want := []string{".env", ".envrc", "a/b/c/.env.local", "d1/d2/d3/d4/d5/d6/.env.six", "infra/terraform.tfstate",
		"infra/terraform.tfstate.backup", "x.tfvars"}
	if !slices.Equal(rel, want) {
		t.Errorf("found %v, want %v", rel, want)
	}
}

func TestScanProjectStopsAtTheLimit(t *testing.T) {
	d := t.TempDir()
	for i := 0; i <= MaxEntries; i++ {
		os.WriteFile(filepath.Join(d, fmt.Sprintf("f%05d", i)), nil, 0o600)
	}
	if _, truncated := ScanProject(d); !truncated {
		t.Error("the scan did not say that a limit stopped it")
	}
	if _, truncated := ScanProject(t.TempDir()); truncated {
		t.Error("an empty directory is truncated")
	}
}

func TestMakeHidesTheListAndTheProject(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	write(t, filepath.Join(dir, ".env"), "A=1")
	write(t, filepath.Join(dir, "sub/.env.local"), "A=1")
	list := []string{filepath.Join(home, ".kube"), filepath.Join(home, ".ssh")}
	always := []string{"/state/pasteless"}
	p := Make(always, list, dir, home, "", nil)
	want := []string{"/state/pasteless", filepath.Join(home, ".kube"), filepath.Join(home, ".ssh"),
		filepath.Join(dir, ".env"), filepath.Join(dir, "sub/.env.local")}
	if !slices.Equal(p.Hide, want) || len(p.Exposed) != 0 || len(p.NotHidden) != 0 {
		t.Errorf("%+v", p)
	}
}

func TestMakeShowsWhatTheRequestNames(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	write(t, filepath.Join(dir, ".env"), "A=1")
	write(t, filepath.Join(dir, "sub/.env.local"), "A=1")
	kube, ssh := filepath.Join(home, ".kube"), filepath.Join(home, ".ssh")
	list := []string{kube, ssh, "/run/user/1/agent.sock"}
	always := []string{"/state/pasteless"}
	cases := []struct {
		name    string
		names   []string
		exposed []string
		not     []string
		refused []string
	}{
		{"a project file, relative", []string{".env"}, []string{filepath.Join(dir, ".env")}, nil, nil},
		{"a project file in a directory", []string{"sub/.env.local"}, []string{filepath.Join(dir, "sub/.env.local")}, nil, nil},
		{"a project file, absolute", []string{filepath.Join(dir, ".env")}, []string{filepath.Join(dir, ".env")}, nil, nil},
		{"a directory of the list, with ~", []string{"~/.kube"}, []string{kube}, nil, nil},
		{"a file inside a hidden directory shows the directory", []string{"~/.kube/config"}, []string{kube}, nil, nil},
		{"the agent of the keys", []string{"ssh-agent"}, []string{"/run/user/1/agent.sock"}, nil, nil},
		{"two names for one path", []string{".env", filepath.Join(dir, ".env")}, []string{filepath.Join(dir, ".env")}, nil, nil},
		{"a file that is not hidden", []string{"README.md"}, nil, []string{"README.md"}, nil},
		{"a parent of a hidden path shows nothing", []string{"~"}, nil, []string{"~"}, nil},
		{"the state of Pasteless is never shown", []string{"/state/pasteless/key", "/state/pasteless"}, nil, nil,
			[]string{"/state/pasteless/key", "/state/pasteless"}},
	}
	for _, tc := range cases {
		p := Make(always, list, dir, home, "/run/user/1/agent.sock", tc.names)
		if !slices.Equal(p.Exposed, tc.exposed) || !slices.Equal(p.NotHidden, tc.not) || !slices.Equal(p.Refused, tc.refused) {
			t.Errorf("%s: exposed %v, not hidden %v, refused %v", tc.name, p.Exposed, p.NotHidden, p.Refused)
		}
		for _, e := range p.Exposed {
			if slices.Contains(p.Hide, e) {
				t.Errorf("%s: %s is exposed and hidden", tc.name, e)
			}
		}
		if !slices.Contains(p.Hide, "/state/pasteless") {
			t.Errorf("%s: the state of Pasteless is not hidden", tc.name)
		}
	}
	// A request that names nothing hides everything.
	p := Make(always, list, dir, home, "", []string{"ssh-agent"}) // no agent: the name is empty
	if len(p.Exposed) != 0 {
		t.Errorf("an empty agent socket shows something: %v", p.Exposed)
	}
}

func TestDisplay(t *testing.T) {
	if got := Display("/srv/app/.env", "/srv/app", "/home/u"); got != ".env" {
		t.Error(got)
	}
	if got := Display("/home/u/.kube", "/srv/app", "/home/u"); got != "~/.kube" {
		t.Error(got)
	}
	if got := Display("/etc/x", "/srv/app", "/home/u"); got != "/etc/x" {
		t.Error(got)
	}
}

func TestValues(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, ".env"), `# a comment with a secret-in-comment
DB_HOST=localhost
DB_PASSWORD="hunter2-hunter2"
export TOKEN=abcDEF123456
SHORT=abc
URL=postgres://user:pa55w0rd@db.example.com:5432/app
`)
	write(t, filepath.Join(d, "dir/token"), "tok_0123456789abcdef\n")
	write(t, filepath.Join(d, "dir/-----"), "-----BEGIN KEY-----\nMIIBVgIBADANBgkq\n-----END KEY-----\n")
	got := map[string]bool{}
	for _, v := range Values([]string{filepath.Join(d, ".env"), filepath.Join(d, "dir")}) {
		got[string(v)] = true
	}
	for _, want := range []string{"hunter2-hunter2", "abcDEF123456", "tok_0123456789abcdef", "MIIBVgIBADANBgkq", "pa55w0rd",
		"postgres://user:pa55w0rd@db.example.com:5432/app", "localhost"} {
		if !got[want] {
			t.Errorf("no value %q in %v", want, got)
		}
	}
	// The name of a variable is not a value, a short value is not looked for, and a comment is not read.
	for _, not := range []string{"abc", "secret-in-comment", "-----BEGIN", "DB_PASSWORD", "TOKEN", "DB_HOST"} {
		if got[not] {
			t.Errorf("the value %q is not a secret value", not)
		}
	}
	if len(Values([]string{filepath.Join(d, "none")})) != 0 {
		t.Error("a path that does not exist has values")
	}
}

func TestRedact(t *testing.T) {
	secret := "hunter2-hunter2/xyz"
	values := [][]byte{[]byte(secret), []byte("another-secret-1"), []byte("hunter2")}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct {
		name, out, want string
	}{
		{"as it is", "the password is " + secret + "\n", "the password is [REDACTED]\n"},
		{"twice", secret + " " + secret, "[REDACTED] [REDACTED]"},
		{"url-encoded", "q=" + url.QueryEscape(secret) + "&x=1", "q=[REDACTED]&x=1"},
		{"url-encoded as a path", "/p/" + url.PathEscape(secret) + "/x", "/p/[REDACTED]/x"},
		{"base64 of the value alone", b64(secret) + "\n", "[REDACTED]\n"},
		{"base64 after a word", "Authorization: Basic " + b64("user:"+secret), "Authorization: Basic [REDACTED]"},
		{"base64 with no padding", strings.TrimRight(b64(secret+"!"), "="), "[REDACTED]"},
		{"base64 of the url alphabet", base64.URLEncoding.EncodeToString([]byte("\xff\xfe" + secret)), "[REDACTED]"},
		{"base64 that does not start at a group", b64("prefix-bytes-" + secret)[5:], "[REDACTED]"},
		{"the longer value goes first", "x " + secret + " y hunter2", "x [REDACTED] y [REDACTED]"},
		{"nothing", "hello world, 1 row\n", "hello world, 1 row\n"},
		{"base64 of other text", b64("this is some other long text that is not secret"), b64("this is some other long text that is not secret")},
		{"a short value is not a secret", "abc true root\n", "abc true root\n"},
	}
	for _, tc := range cases {
		got, changed := Redact(values, []byte(tc.out))
		if string(got) != tc.want || changed != (tc.out != tc.want) {
			t.Errorf("%s: %q %v, want %q", tc.name, got, changed, tc.want)
		}
	}
	if got, changed := Redact(nil, []byte(secret)); changed || string(got) != secret {
		t.Error("no value must change nothing")
	}
	if got, changed := Redact(values, nil); changed || len(got) != 0 {
		t.Error("no output must change nothing")
	}
}

// The check does not read the noise of .git, and it reads the other files (ADR 0056).
func TestValuesSkipTheNoiseOfGit(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "store/.git/config"), "url = https://user:tok_0123456789@host/r\n")
	write(t, filepath.Join(d, "store/.git/hooks/pre-commit.sample"), "the directory of the repository\n")
	write(t, filepath.Join(d, "store/.git/logs/HEAD"), "commit: repository-message\n")
	write(t, filepath.Join(d, "store/.git/index"), "indexed-content-1\n")
	write(t, filepath.Join(d, "store/.git/description"), "Unnamed repository; edit this file\n")
	write(t, filepath.Join(d, "store/.git/objects/ab/cdef"), "object-content-1\n")
	write(t, filepath.Join(d, "store/data"), "plain-value-12345\n")
	got := map[string]bool{}
	for _, v := range Values([]string{filepath.Join(d, "store")}) {
		got[string(v)] = true
	}
	for _, want := range []string{"tok_0123456789", "plain-value-12345"} {
		if !got[want] {
			t.Errorf("no value %q", want)
		}
	}
	for _, not := range []string{"directory", "repository", "repository-message", "indexed-content-1", "object-content-1"} {
		if got[not] {
			t.Errorf("the value %q is noise", not)
		}
	}
	// A request that names a skipped path reads it.
	vs := Values([]string{filepath.Join(d, "store/.git/hooks")})
	if len(vs) == 0 {
		t.Error("a named path is not read")
	}
}

// A request can show the socket of a container runtime: it names the path (design 6.4).
func TestUnhideTheSocketOfARuntime(t *testing.T) {
	list := []string{"/var/run/docker.sock", "/run/user/1000/podman/podman.sock"}
	p := Make(nil, list, t.TempDir(), "/home/u", "", []string{"/run/user/1000/podman/podman.sock"})
	if !slices.Equal(p.Hide, []string{"/var/run/docker.sock"}) || !slices.Equal(p.Exposed, []string{"/run/user/1000/podman/podman.sock"}) {
		t.Errorf("hide %v, exposed %v", p.Hide, p.Exposed)
	}
}
