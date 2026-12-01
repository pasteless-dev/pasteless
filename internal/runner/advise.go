package runner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
)

const maxAskReplyBytes = 32 << 10

// Advise is `pasteless advise` (ADR 0017): the default advice command. It reads
// the input of ADR 0016 on stdin, and does not use it: the runner makes the job
// from the input that it gave. It asks the runner for the advice of the advisors
// on ctl, which is descriptor 3. It prints the output that the runner gives. It
// returns the exit code.
func Advise(stdin io.Reader, ctl io.ReadWriter, stdout, stderr io.Writer) int {
	io.Copy(io.Discard, io.LimitReader(stdin, 1<<20)) // the runner waits until we read, or we end
	if _, err := io.WriteString(ctl, AskLine+"\n"); err != nil {
		fmt.Fprintf(stderr, "pasteless advise: cannot ask the runner: %v\n", err)
		return 1
	}
	line, err := bufio.NewReaderSize(io.LimitReader(ctl, maxAskReplyBytes), maxAskReplyBytes).ReadBytes('\n')
	if err != nil {
		fmt.Fprintf(stderr, "pasteless advise: the runner did not answer: %v\n", err)
		return 1
	}
	var reply AskReply
	if err := json.Unmarshal(line, &reply); err != nil {
		fmt.Fprintf(stderr, "pasteless advise: the answer of the runner is not valid: %v\n", err)
		return 1
	}
	switch {
	case reply.Error == ErrNoAdvisor:
		fmt.Fprintln(stderr, "pasteless advise: no advisor can give advice")
		return 1
	case reply.Error != "":
		fmt.Fprintf(stderr, "pasteless advise: %s\n", reply.Error)
		return 1
	case len(reply.Output) == 0:
		fmt.Fprintln(stderr, "pasteless advise: the runner gave no advice")
		return 1
	}
	stdout.Write(append(reply.Output, '\n'))
	return 0
}
