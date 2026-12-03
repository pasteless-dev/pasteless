package relay

import (
	"strings"
	"testing"
)

func TestEnsureRunningRefusesALongPath(t *testing.T) {
	dir := "/tmp/" + strings.Repeat("a", 100)
	err := EnsureRunning(dir)
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("got %v", err)
	}
}
