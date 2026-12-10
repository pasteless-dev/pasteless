package relaynet

import (
	"strings"
	"testing"
)

// The relay starts a relay only for the default address.
func TestEnsureRunningStartsOnlyTheDefault(t *testing.T) {
	err := EnsureRunning("127.0.0.1:1", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "only on") {
		t.Fatalf("got %v", err)
	}
}
