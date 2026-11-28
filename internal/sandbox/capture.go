package sandbox

import "fmt"

// Limits of the output of one stream (ADR 0012). A stream larger than
// HeadBytes + TailBytes keeps its first HeadBytes and its last TailBytes.
const (
	HeadBytes = 8 << 10
	TailBytes = 8 << 10
)

// capture keeps the start and the end of a stream, and counts the bytes.
// It is not safe for concurrent use: the writer of one pipe uses it.
type capture struct {
	head, tail []byte
	total      int64
}

func (c *capture) Write(p []byte) (int, error) {
	n := len(p)
	c.total += int64(n)
	if room := HeadBytes - len(c.head); room > 0 {
		k := min(room, len(p))
		c.head = append(c.head, p[:k]...)
		p = p[k:]
	}
	if len(p) > 0 {
		c.tail = append(c.tail, p...)
		if len(c.tail) > TailBytes {
			c.tail = append(c.tail[:0], c.tail[len(c.tail)-TailBytes:]...)
		}
	}
	return n, nil
}

// bytes returns the output, and whether bytes in the middle were left out.
// The marker is on its own line.
func (c *capture) bytes() (out []byte, truncated bool) {
	omitted := c.total - int64(len(c.head)) - int64(len(c.tail))
	out = append(out, c.head...)
	if omitted > 0 {
		out = append(out, fmt.Sprintf("\n[... %d bytes omitted ...]\n", omitted)...)
	}
	out = append(out, c.tail...)
	return out, omitted > 0
}
