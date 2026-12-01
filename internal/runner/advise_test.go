package runner

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// A fake asker that gives fixed advice.
type fixedAsker struct{ out string }

func (f fixedAsker) AskAdvisors(ctx context.Context, in *AdviceInput) AskReply {
	return AskReply{Output: []byte(f.out)}
}

// A command that does what `pasteless advise` does, with a shell.
const askScript = `cat >/dev/null
echo '{"ask":"advisors"}' >&3
read line <&3
case "$line" in
  *no-advisor*) echo "no advisor" >&2; exit 1 ;;
esac
echo "$line" | sed 's/^{"output"://; s/}$//'
`

func TestAdviceCommandAsksTheRunnerOnDescriptor3(t *testing.T) {
	a := &AdviceCommand{Argv: []string{script(t, askScript)}, Timeout: 10 * time.Second}
	// No asker: no advisor exists. The reason is no_advisor, and not failed.
	_, err := a.Run(context.Background(), testInput(), nil, nil)
	if err == nil || noAdviceCode(err) != protocol.NoAdviceNoAdvisor {
		t.Errorf("no asker: %v (%q)", err, noAdviceCode(err))
	}
	// The core of a runner: the keyring has no advisor.
	c := &Core{}
	if _, err := a.Run(context.Background(), testInput(), c, nil); noAdviceCode(err) != protocol.NoAdviceNoAdvisor {
		t.Errorf("core: %v (%q)", err, noAdviceCode(err))
	}
	// An asker that has advice: the command prints it, and the runner checks it.
	v, err := a.Run(context.Background(), testInput(), fixedAsker{goodAdvice}, nil)
	if err != nil || v.Recommendation != "accept" || v.Name != "fake" {
		t.Errorf("asker: %v %+v", err, v)
	}
	// An asker whose advice is not valid is refused, as the output of any command.
	if _, err := a.Run(context.Background(), testInput(), fixedAsker{`{"name":"x"}`}, nil); noAdviceCode(err) != protocol.NoAdviceBadOutput {
		t.Errorf("bad advice: %v (%q)", err, noAdviceCode(err))
	}
}

// A command that does not ask is a command like any other, and a failure that is
// not an answer "no advisor" has the reason failed.
func TestAdviceCommandThatDoesNotAsk(t *testing.T) {
	a := &AdviceCommand{Argv: []string{script(t, `exit 1`)}, Timeout: 10 * time.Second}
	if _, err := a.Run(context.Background(), testInput(), nil, nil); noAdviceCode(err) != protocol.NoAdviceFailed {
		t.Errorf("%v (%q)", err, noAdviceCode(err))
	}
	// A child that keeps descriptor 3 open does not hold the runner.
	b := &AdviceCommand{Argv: []string{script(t, `(sleep 5 >/dev/null 2>&1 <&3 &) ; echo '`+goodAdvice+`'`)}, Timeout: 10 * time.Second}
	start := time.Now()
	if v, err := b.Run(context.Background(), testInput(), nil, nil); err != nil || v == nil {
		t.Errorf("child: %v %+v", err, v)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("a child that keeps descriptor 3 held the runner for %v", time.Since(start))
	}
}

// Advise is `pasteless advise`.
func TestAdvise(t *testing.T) {
	run := func(reply string) (int, string, string) {
		runnerEnd, cmdEnd, err := socketPair()
		if err != nil {
			t.Fatal(err)
		}
		defer runnerEnd.Close()
		defer cmdEnd.Close()
		go func() {
			buf := make([]byte, 64)
			n, _ := runnerEnd.Read(buf)
			if !strings.Contains(string(buf[:n]), `"ask":"advisors"`) {
				t.Errorf("the command asked %q", buf[:n])
			}
			runnerEnd.Write([]byte(reply + "\n"))
		}()
		var out, errb bytes.Buffer
		code := Advise(strings.NewReader(`{"version":1}`), cmdEnd, &out, &errb)
		return code, out.String(), errb.String()
	}
	if code, out, _ := run(`{"output":{"name":"x"}}`); code != 0 || strings.TrimSpace(out) != `{"name":"x"}` {
		t.Errorf("output: %d %q", code, out)
	}
	if code, out, errs := run(`{"error":"no-advisor"}`); code != 1 || out != "" || !strings.Contains(errs, "no advisor") {
		t.Errorf("no advisor: %d %q %q", code, out, errs)
	}
	if code, _, _ := run(`{"error":"other"}`); code != 1 {
		t.Errorf("other error: %d", code)
	}
	if code, _, _ := run(`{}`); code != 1 {
		t.Errorf("empty answer: %d", code)
	}
	if code, _, _ := run(`not json`); code != 1 {
		t.Errorf("bad answer: %d", code)
	}
}

func TestAdviceCommandFor(t *testing.T) {
	// A test binary cannot be the default: `advise` would run the tests again.
	if _, err := adviceCommandFor(nil, "/srv"); err == nil || !strings.Contains(err.Error(), "test binary") {
		t.Errorf("default in a test: %v", err)
	}
	given := &AdviceCommand{Argv: []string{"./examples/a.py", "x"}, Timeout: time.Second}
	got, err := adviceCommandFor(given, "/srv/app")
	if err != nil || got.Argv[0] != filepath.Join("/srv/app", "examples/a.py") || got.Argv[1] != "x" || got.Timeout != time.Second {
		t.Errorf("relative: %v %+v", err, got)
	}
	if given.Argv[0] != "./examples/a.py" {
		t.Error("the options changed")
	}
	if got, _ := adviceCommandFor(&AdviceCommand{Argv: []string{"python3", "a.py"}}, "/srv/app"); got.Argv[0] != "python3" {
		t.Errorf("a name without a slash: %v", got.Argv)
	}
	if _, err := adviceCommandFor(&AdviceCommand{}, "/srv"); err == nil {
		t.Error("an empty command")
	}
}
