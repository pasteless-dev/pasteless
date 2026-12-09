package runner

import (
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
)

func TestLastIn(t *testing.T) {
	rs := []store.RunnerInfo{{Name: "a", Dir: "/x"}, {Name: "b", Dir: "/y"}, {Name: "c", Dir: "/y"}}
	if r, ok := LastIn(rs, "/y"); !ok || r.Name != "b" {
		t.Errorf("got %v %v", r, ok)
	}
	if _, ok := LastIn(rs, "/z"); ok {
		t.Error("found a runner for an unknown directory")
	}
}

func TestNewNameEndsWithTheStartOfTheKey(t *testing.T) {
	id := "mldsa44:83a3b44e7767b31b3693dbaeb2bf1dc93d0efd3307789cb6427570265238800f"
	got := NewName(id)
	if !strings.HasSuffix(got, "-83a3b44e") || !strings.Contains(got, "@") {
		t.Errorf("NewName = %q", got)
	}
	if NewName(id) != got {
		t.Error("the name changes for the same key")
	}
}
