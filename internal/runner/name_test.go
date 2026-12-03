package runner

import (
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
)

func TestNewNameIsNew(t *testing.T) {
	a, err := NewName()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewName()
	if a == b || !strings.Contains(a, "@") {
		t.Errorf("names: %q, %q", a, b)
	}
}

func TestLastIn(t *testing.T) {
	rs := []store.RunnerInfo{{Name: "a", Dir: "/x"}, {Name: "b", Dir: "/y"}, {Name: "c", Dir: "/y"}}
	if r, ok := LastIn(rs, "/y"); !ok || r.Name != "b" {
		t.Errorf("got %v %v", r, ok)
	}
	if _, ok := LastIn(rs, "/z"); ok {
		t.Error("found a runner for an unknown directory")
	}
}
