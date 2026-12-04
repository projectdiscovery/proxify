package proxify

import (
	"net/textproto"
	"strconv"
	"strings"
)

// fitContentLength sets Content-Length to the size of the edited body when
// match-replace rules changed the message but left that header as it was.
// A Content-Length the rules wrote themselves is kept, so a deliberate
// mismatch still reaches the other side.
func fitContentLength(before, after string) string {
	head, body, ok := strings.Cut(after, "\r\n\r\n")
	if !ok {
		return after
	}
	lines := strings.Split(head, "\r\n")
	i, value := contentLengthLine(lines)
	if i < 0 {
		return after
	}
	beforeHead, _, _ := strings.Cut(before, "\r\n\r\n")
	if _, original := contentLengthLine(strings.Split(beforeHead, "\r\n")); original != value {
		return after
	}
	lines[i] = "Content-Length: " + strconv.Itoa(len(body))
	return strings.Join(lines, "\r\n") + "\r\n\r\n" + body
}

// contentLengthLine returns the index and value of the Content-Length header
// among the lines of a message head, or -1 when there is none.
func contentLengthLine(lines []string) (int, string) {
	for i := 1; i < len(lines); i++ {
		name, value, ok := strings.Cut(lines[i], ":")
		if ok && textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name)) == "Content-Length" {
			return i, strings.TrimSpace(value)
		}
	}
	return -1, ""
}
