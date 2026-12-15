package approval

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
)

// The UI starts a runner and an advisor on one relay: the first entry that is not a server. With
// none, it says so and starts nothing (ADR 0055).
func TestChildRelay(t *testing.T) {
	for _, c := range []struct{ list, want string }{
		{"127.0.0.1:1,https://pasteless.dev", "127.0.0.1:1"},
		{"https://pasteless.dev,tls://relay.example:443,127.0.0.1:1", "tls://relay.example:443"},
		{"https://pasteless.dev", ""},
	} {
		if got := childRelay(relaynet.MustParseList(c.list)); got != c.want {
			t.Errorf("%s: %q, want %q", c.list, got, c.want)
		}
	}
	_, err := startChild(exec.Command("true"), nil, "", "the runner")
	if err == nil || !strings.Contains(err.Error(), "cannot start the runner") {
		t.Errorf("a list with no relay on a TCP port: %v", err)
	}
}
