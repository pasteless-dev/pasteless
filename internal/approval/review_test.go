package approval

import (
	"crypto/hpke"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

func privateDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	os.Chmod(d, 0o700)
	return d
}

// reviewWorld has a user with one device and one runner.
type reviewWorld struct {
	t      *testing.T
	st     *store.Store
	id     *store.Identity
	runner *store.KeyPair
	dev    string // the ID of the environment of the runner: the ID of its key (ADR 0048)
}

func newReviewWorld(t *testing.T) *reviewWorld {
	st, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	r, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, x := r.PublicKeys()
	if err := id.AddLocalRunner("", pub, x); err != nil {
		t.Fatal(err)
	}
	return &reviewWorld{t: t, st: st, id: id, runner: r, dev: string(r.KeyID())}
}

// review makes a sealed review. mutate changes the message before it is signed.
func (w *reviewWorld) review(signer *store.KeyPair, env string, to []protocol.KeyID, mutate func(*protocol.Review)) *protocol.Sealed {
	w.t.Helper()
	rv := protocol.Review{ID: env + ":1", Request: protocol.Hash("sha256:" + strings.Repeat("a", 64)), To: to,
		Requester: protocol.ReviewRequester{Key: w.id.Device.KeyID(), Name: "sandbox", User: w.id.User.Pin(),
			UserName: "alice", Roles: []string{"admin"}},
		Env: env, Command: "kubectl get pods", Mode: protocol.ModeRead, Expose: []string{}, Why: "check the pods",
		Facts: []protocol.Fact{{Group: "location", Name: "host", Value: "laptop"},
			{Group: "location", Name: "user", Value: "chmd"}, {Group: "location", Name: "directory", Value: "/srv/app"},
			{Group: "enforcement", Name: "file system", Value: "read-only"}},
		Blockers: []string{"no advice"}, Policy: 1, Org: w.id.OrgRef(),
		Expires: time.Now().Add(time.Hour).UTC().Truncate(time.Second)}
	if mutate != nil {
		mutate(&rv)
	}
	e, err := protocol.SignMessage(&rv, signer.Signer())
	if err != nil {
		w.t.Fatal(err)
	}
	_, x := w.id.Device.PublicKeys()
	s, err := protocol.SealEnvelope(protocol.SealedReview, env, []hpke.PublicKey{x}, e)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func TestVerifyReview(t *testing.T) {
	w := newReviewWorld(t)
	me := []protocol.KeyID{w.id.Device.KeyID()}
	stranger, _ := store.NewKeyPair()

	r, err := VerifyReview(w.review(w.runner, w.dev, me, nil), w.id.Device, w.id.Org)
	if err != nil {
		t.Fatal(err)
	}
	if r.Msg.Command != "kubectl get pods" || r.Hash == "" {
		t.Fatalf("%+v", r)
	}

	bad := map[string]*protocol.Sealed{
		"signed by a key that is not the runner": w.review(stranger, "dev", me, nil),
		"an environment with no runner":          w.review(w.runner, "prod", me, nil),
		"another organization": w.review(w.runner, w.dev, me, func(r *protocol.Review) {
			r.Org.Pin = protocol.Hash("sha256:" + strings.Repeat("e", 64))
		}),
		"this device is not in to": w.review(w.runner, w.dev, []protocol.KeyID{stranger.KeyID()}, nil),
	}
	// The environment of the envelope and of the message must be the same.
	mixed := w.review(w.runner, w.dev, me, func(r *protocol.Review) { r.Env = w.dev })
	mixed.Env = "prod"
	bad["envelope of another environment"] = mixed
	notReview := w.review(w.runner, w.dev, me, nil)
	notReview.Type = protocol.SealedStatus
	bad["not a review"] = notReview
	for name, s := range bad {
		if _, err := VerifyReview(s, w.id.Device, w.id.Org); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A review for another device cannot be opened.
	other, _ := store.NewKeyPair()
	if _, err := VerifyReview(w.review(w.runner, w.dev, me, nil), other, w.id.Org); err == nil {
		t.Error("another device opened a review")
	}
}

func TestReviewTextShowsWhereTheAdviceComes(t *testing.T) {
	w := newReviewWorld(t)
	me := []protocol.KeyID{w.id.Device.KeyID()}
	adv, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, x := adv.PublicKeys()
	if err := w.id.AddLocalAdvisor("gpu-box", pub, x); err != nil {
		t.Fatal(err)
	}
	r, err := VerifyReview(w.review(w.runner, w.dev, me, func(rv *protocol.Review) {
		rv.Advice = &protocol.Advice{Name: "qwen3-8b", Recommendation: "accept", Strength: "strong", ModeCorrect: true,
			ModeStrength: "strong", Explanation: "reads only"}
		rv.Origin, rv.Advisor = protocol.OriginAdvisor, adv.KeyID()
	}), w.id.Device, w.id.Org)
	if err != nil {
		t.Fatal(err)
	}
	text := reviewText(r, time.Now())
	for _, want := range []string{`From the advisor "gpu-box"`, "qwen3-8b: accept (strong)", "reads only"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

func TestReviewText(t *testing.T) {
	w := newReviewWorld(t)
	me := []protocol.KeyID{w.id.Device.KeyID()}
	now := time.Now()
	r, _ := VerifyReview(w.review(w.runner, w.dev, me, func(rv *protocol.Review) {
		rv.Mode = protocol.ModeIrreversible
		rv.Expose = []string{"device:/dev/sda", "processes"}
		rv.Command = "echo \u202egnp.exe"
		rv.Blockers = []string{"the mode is irreversible", "exposes a device", "no advice"}
	}), w.id.Device, w.id.Org)
	text := reviewText(r, now)
	for _, want := range []string{
		"ON " + strings.ToUpper(w.dev) + " — IRREVERSIBLE", "runs on host laptop, as user chmd, in /srv/app", "cannot be undone",
		"request " + w.dev + ":1", "the device /dev/sda", "host processes", "Requested by: sandbox (owner: alice, roles: admin)", `Agent says: "check the pods"`,
		"enforcement  file system  read-only", "Advice: none",
		"Auto-accept: blocked — the mode is irreversible; exposes a device; no advice", "Valid until",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	// A direction mark does not change how the command looks.
	if strings.Contains(text, "\u202e") || !strings.Contains(text, `\u{202E}`) {
		t.Errorf("the direction mark is not shown as text:\n%s", text)
	}
	// An old review says so.
	if old := reviewText(r, now.Add(2*time.Hour)); !strings.Contains(old, "has expired") {
		t.Error("an expired review is not marked")
	}
}

func TestTitleShowsTheName(t *testing.T) {
	if got := title("prod", ""); got != "prod" {
		t.Errorf("%q", got)
	}
	if got := title("mldsa44:3f9a1c", "laptop, project b"); got != "laptop, project b" {
		t.Errorf("%q", got)
	}
	if got := title("prod", "a\x1b[31mb"); strings.Contains(got, "\x1b") {
		t.Errorf("an escape sequence in %q", got)
	}
}

func TestTitleWithIDShowsTheNameAndTheID(t *testing.T) {
	if got := titleWithID("prod", ""); got != "prod" {
		t.Errorf("%q", got)
	}
	if got := titleWithID("mldsa44:3f9a1c", "laptop, project b"); got != "laptop, project b (mldsa44:3f9a1c)" {
		t.Errorf("%q", got)
	}
	if got := titleWithID("prod", "a\x1b[31mb"); strings.Contains(got, "\x1b") {
		t.Errorf("an escape sequence in %q", got)
	}
}

func TestTheBannerShowsTheNameAndTheID(t *testing.T) {
	w := newReviewWorld(t)
	me := []protocol.KeyID{w.id.Device.KeyID()}
	if err := w.id.SetName(w.dev, "laptop, project b"); err != nil {
		t.Fatal(err)
	}
	r, err := VerifyReview(w.review(w.runner, w.dev, me, nil), w.id.Device, w.id.Org)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "laptop, project b" {
		t.Fatalf("name %q", r.Name)
	}
	if text := reviewText(r, time.Now()); !strings.Contains(text, "ON LAPTOP, PROJECT B ("+strings.ToUpper(w.dev)+")") {
		t.Errorf("Format:\n%s", text)
	}
	if text := strings.Join(reviewLines(r, time.Now(), 200, ""), "\n"); !strings.Contains(text, "ON LAPTOP, PROJECT B ("+strings.ToUpper(w.dev)+")") {
		t.Errorf("TUI:\n%s", text)
	}
}

// reviewText is the text of a review, as the TUI shows it, with no colors.
func reviewText(r *Review, now time.Time) string {
	return ansi.Strip(strings.Join(reviewLines(r, now, 200, ""), "\n"))
}
