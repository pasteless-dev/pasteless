package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// DefaultAdviceArgs are the words of the default advice command, after the path
// of the program of the runner: `pasteless advise` (ADR 0017, ADR 0019).
var DefaultAdviceArgs = []string{"advise"}

// adviceCommandFor gives the advice command of a runner: the one that the
// options name, or the default. Every runner has one (ADR 0019). A relative path
// with a slash is read from the working directory wd, because the command runs
// in another directory.
func adviceCommandFor(given *AdviceCommand, wd string) (*AdviceCommand, error) {
	if given == nil {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("runner: cannot find the program of the runner for `advise`: %w", err)
		}
		if strings.HasSuffix(filepath.Base(exe), ".test") {
			// A test that calls Serve must name a command. `advise` in a test binary
			// would run the whole test suite again.
			return nil, fmt.Errorf("runner: %s is a test binary: give ServeOptions.AdviceCommand", exe)
		}
		return &AdviceCommand{Argv: append([]string{exe}, DefaultAdviceArgs...)}, nil
	}
	adv := *given
	adv.Argv = slices.Clone(adv.Argv)
	if len(adv.Argv) == 0 {
		return nil, fmt.Errorf("runner: the advice command is empty")
	}
	if strings.Contains(adv.Argv[0], "/") && !filepath.IsAbs(adv.Argv[0]) {
		adv.Argv[0] = filepath.Join(wd, adv.Argv[0])
	}
	return &adv, nil
}
