package main

import (
	"strings"
	"testing"
)

// The help names every command of main.
func TestUsageNamesTheCommands(t *testing.T) {
	for _, c := range []string{"invite", "join", "serve", "label", "advisor", "relay"} {
		if !strings.Contains(usageText, "\n  "+c+" ") {
			t.Errorf("the help does not name the command %s", c)
		}
	}
}
