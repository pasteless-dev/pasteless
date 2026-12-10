package relaynet

import (
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/protocol"
)

// The relay starts a relay only for the default address.
func TestEnsureRunningStartsOnlyTheDefault(t *testing.T) {
	err := EnsureRunning("127.0.0.1:1", []protocol.Hash{protocol.Hash("sha256:" + strings.Repeat("a", 64))})
	if err == nil || !strings.Contains(err.Error(), "only on") {
		t.Fatalf("got %v", err)
	}
}
