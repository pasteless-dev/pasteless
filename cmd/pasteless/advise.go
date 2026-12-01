package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/runner"
)

// runAdvise is `pasteless advise`, the default advice command (ADR 0017). A
// runner starts it, and gives it a socket as descriptor 3.
func runAdvise() {
	var st syscall.Stat_t
	if err := syscall.Fstat(3, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		fmt.Fprintln(os.Stderr, "pasteless advise: a runner starts this command, and gives it a socket as descriptor 3")
		os.Exit(2)
	}
	os.Exit(runner.Advise(os.Stdin, os.NewFile(3, "runner"), os.Stdout, os.Stderr))
}
