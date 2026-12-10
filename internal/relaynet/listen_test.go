package relaynet

import (
	"errors"
	"testing"

	"github.com/pasteless-dev/pasteless/relay"
)

func TestSecondRelay(t *testing.T) {
	s, err := Listen("127.0.0.1:0", relay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := Listen(s.Addr(), relay.Config{}); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second relay: %v", err)
	}
}
