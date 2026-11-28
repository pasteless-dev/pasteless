// Command couldyou is the client of the agent: it runs a command on another
// machine, after a user approves it (design 4.11).
package main

import (
	"fmt"
	"os"

	"github.com/pasteless-dev/pasteless/internal/couldyou"
)

func main() {
	cfg, err := couldyou.DefaultConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "couldyou: %v\n", err)
		os.Exit(couldyou.NoResult)
	}
	os.Exit(couldyou.Execute(os.Args[1:], os.Stdout, os.Stderr, cfg))
}
