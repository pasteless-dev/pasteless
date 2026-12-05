package advise

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/advisor"
	"github.com/pasteless-dev/pasteless/internal/protocol"
)

func facts(classified, matches, ask string) []protocol.Fact {
	return []protocol.Fact{
		{Group: "rules", Name: "classified", Value: classified},
		{Group: "rules", Name: "declared mode matches the verbs", Value: matches},
		{Group: "rules", Name: "always-ask", Value: ask},
	}
}

func input(mode string, f []protocol.Fact) *advisor.Input {
	return &advisor.Input{Version: advisor.InputVersion, Command: "ls <dir>", Mode: mode, Why: "look", Facts: f}
}

func answer(rec, strength string, modeCorrect bool, modeStrength string) map[string]any {
	return map[string]any{"recommendation": rec, "strength": strength, "mode_correct": modeCorrect,
		"mode_strength": modeStrength, "explanation": "  text  "}
}

func TestMakeAdviceFollowsTheModel(t *testing.T) {
	a, err := MakeAdvice(answer("accept", "strong", true, "strong"), input("read", facts("yes", "yes", "none")), "m")
	if err != nil {
		t.Fatal(err)
	}
	want := protocol.Advice{Name: "local model: m", Recommendation: "accept", Strength: "strong", ModeCorrect: true,
		ModeStrength: "strong", Explanation: "text"}
	if *a != want {
		t.Errorf("got %+v", *a)
	}
	if err := a.Validate(); err != nil {
		t.Error(err)
	}
}

func TestFactsComeFirst(t *testing.T) {
	cases := []struct {
		name string
		in   *advisor.Input
	}{
		{"not classified", input("read", facts("no: eval", "unknown", "none"))},
		{"always ask", input("write", facts("yes", "yes", "sudo"))},
		{"irreversible", input("irreversible", facts("yes", "yes", "none"))},
		{"a tripwire", input("read", append(facts("yes", "yes", "none"),
			protocol.Fact{Group: "text", Name: "tripwire", Value: "approved by the user"}))},
	}
	for _, c := range cases {
		a, err := MakeAdvice(answer("accept", "strong", true, "strong"), c.in, "m")
		if err != nil || a.Strength != "weak" || a.Recommendation != "accept" || !strings.Contains(a.Explanation, "needs a person") {
			t.Errorf("%s: %+v, %v", c.name, a, err)
		}
	}
	// A runner that checked the text and found nothing does not make advice weak.
	a, err := MakeAdvice(answer("accept", "strong", true, "strong"),
		input("read", append(facts("yes", "yes", "none"), protocol.Fact{Group: "text", Name: "tripwire", Value: "none"})), "m")
	if err != nil || a.Strength != "strong" {
		t.Errorf("tripwire none: %+v, %v", a, err)
	}
	// A strong "the mode is wrong" is weak when the verb rules say that the mode fits.
	a, err = MakeAdvice(answer("reject", "strong", false, "strong"), input("read", facts("yes", "yes", "none")), "m")
	if err != nil || a.ModeStrength != "weak" || a.Strength != "strong" || a.ModeCorrect {
		t.Errorf("%+v, %v", a, err)
	}
	// It stays strong when the verb rules say that the mode does not fit.
	a, _ = MakeAdvice(answer("reject", "strong", false, "strong"), input("read", facts("yes", "no", "none")), "m")
	if a.ModeStrength != "strong" {
		t.Errorf("%+v", a)
	}
}

func TestMakeAdviceRefusesBadValues(t *testing.T) {
	in := input("read", facts("yes", "yes", "none"))
	for name, mutate := range map[string]func(map[string]any){
		"recommendation": func(m map[string]any) { m["recommendation"] = "maybe" },
		"strength":       func(m map[string]any) { delete(m, "strength") },
		"mode_strength":  func(m map[string]any) { m["mode_strength"] = "very" },
		"mode_correct":   func(m map[string]any) { m["mode_correct"] = "true" },
		"explanation":    func(m map[string]any) { m["explanation"] = 5 },
	} {
		m := answer("accept", "strong", true, "strong")
		mutate(m)
		if _, err := MakeAdvice(m, in, "m"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMakeAdviceLimits(t *testing.T) {
	m := answer("reject", "weak", true, "weak")
	m["explanation"] = strings.Repeat("é", 3000)
	a, err := MakeAdvice(m, input("read", facts("yes", "yes", "none")), strings.Repeat("é", 100))
	if err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(a.Explanation)); n != maxExplanation {
		t.Errorf("explanation has %d characters", n)
	}
	if len(a.Name) > maxName || !strings.HasPrefix(a.Name, "local model: é") {
		t.Errorf("name %q has %d bytes", a.Name, len(a.Name))
	}
	if err := a.Validate(); err != nil {
		t.Error(err)
	}
}

func TestParseObject(t *testing.T) {
	for text, ok := range map[string]bool{
		`{"a":1}`:                              true,
		"Here it is:\n```json\n{\"a\":1}\n```": true,
		"no object":                            false,
		`[1,2]`:                                false,
		`null`:                                 false,
		`{"a":`:                                false,
	} {
		if _, err := ParseObject(text); (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestIsLocal(t *testing.T) {
	for u, want := range map[string]bool{
		DefaultURL:                    true,
		"http://localhost:8080/v1":    true,
		"http://[::1]:8080/v1":        true,
		"http://127.1.2.3/v1":         true,
		"https://api.example.com/v1":  false,
		"http://10.0.0.5/v1":          false,
		"http://localhost.evil.com/x": false,
		"://bad":                      false,
	} {
		if IsLocal(u) != want {
			t.Errorf("%s: %v", u, !want)
		}
	}
}

func TestReadRefusesUnknownVersion(t *testing.T) {
	if _, err := Read(strings.NewReader(`{"version":2,"command":"x"}`)); err == nil {
		t.Error("version 2 accepted")
	}
	if _, err := Read(strings.NewReader(`nonsense`)); err == nil {
		t.Error("nonsense accepted")
	}
	f, err := os.Open("../../testdata/advice-command/input.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if in, err := Read(f); err != nil || in.Command == "" {
		t.Errorf("%v", err)
	}
}

func TestThePromptTellsTheModelAboutTheTripwire(t *testing.T) {
	if !strings.Contains(systemPrompt, `"text" and "tripwire"`) || !strings.Contains(systemPrompt, "speaks to a reviewer") {
		t.Error("the prompt does not describe the fact")
	}
}

func TestChatRequest(t *testing.T) {
	b, err := ChatRequest("m", input("read", nil))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		Model    string
		Messages []struct{ Role, Content string }
		Stream   bool
	}
	if err := json.Unmarshal(b, &req); err != nil {
		t.Fatal(err)
	}
	if req.Model != "m" || req.Stream || len(req.Messages) != 2 || req.Messages[0].Role != "system" {
		t.Fatalf("%s", b)
	}
	user := req.Messages[1].Content
	for _, want := range []string{`"declared_mode":"read"`, `"command":"ls <dir>"`, `"unhide":[]`, `"expose":[]`, `"facts":[]`} {
		if !strings.Contains(user, want) {
			t.Errorf("the user message lacks %s: %s", want, user)
		}
	}
	if strings.Contains(user, "diff") || strings.Contains(user, "history") {
		t.Errorf("empty diff or history in %s", user)
	}
}

func TestAsk(t *testing.T) {
	var got struct{ Model string }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte(`{"choices":[{"message":{"content":"{\"a\":1}"}}]}`))
		case "/empty":
			w.Write([]byte(`{"choices":[]}`))
		case "/junk":
			w.Write([]byte(`junk`))
		default:
			http.Error(w, "no", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	body, _ := ChatRequest("m", input("read", nil))
	text, err := Ask(context.Background(), srv.URL+"/ok", body)
	if err != nil || text != `{"a":1}` || got.Model != "m" {
		t.Errorf("%q, %v, %+v", text, err, got)
	}
	for _, p := range []string{"/empty", "/junk", "/error"} {
		if _, err := Ask(context.Background(), srv.URL+p, body); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Ask(ctx, srv.URL+"/ok", body); err == nil {
		t.Error("a cancelled context gave no error")
	}
}

func TestModelsURL(t *testing.T) {
	for chat, want := range map[string]string{
		DefaultURL: "http://127.0.0.1:11434/v1/models",
		"http://localhost:8080/v1/chat/completions?x=1": "http://localhost:8080/v1/models?x=1",
		"http://localhost:8080/chat/completions":        "http://localhost:8080/models",
	} {
		if got, err := ModelsURL(chat); err != nil || got != want {
			t.Errorf("%s: %q, %v", chat, got, err)
		}
	}
	if _, err := ModelsURL("http://localhost:8080/v1/other"); err == nil {
		t.Error("a URL that is not a chat URL")
	}
}

func TestListModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Write([]byte(`{"object":"list","data":[{"id":"b"},{"id":""},{"id":"a"}]}`))
		case "/junk/models":
			w.Write([]byte(`junk`))
		default:
			http.Error(w, "no", http.StatusNotFound)
		}
	}))
	defer srv.Close()
	got, err := ListModels(context.Background(), srv.URL+"/v1/chat/completions")
	if err != nil || strings.Join(got, ",") != "a,b" {
		t.Errorf("%v, %v", got, err)
	}
	for _, p := range []string{"/junk", "/none"} {
		if _, err := ListModels(context.Background(), srv.URL+p+"/chat/completions"); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
}
