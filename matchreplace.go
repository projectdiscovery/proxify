package proxify

import (
	"bytes"
	"io"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
)

// readChunkedBody reads a chunked body into memory and returns it with the
// length to announce instead. The rules edit a dump of the message, and in a
// chunked dump the chunk sizes no longer fit once a rule changes the body, so
// the message is dumped with a Content-Length that fitContentLength can fix.
// ok is false when the body is not chunked and is left as it is.
func readChunkedBody(transferEncoding []string, body io.ReadCloser) (data []byte, ok bool, err error) {
	if body == nil || body == http.NoBody || len(transferEncoding) == 0 || !strings.EqualFold(transferEncoding[len(transferEncoding)-1], "chunked") {
		return nil, false, nil
	}
	data, err = io.ReadAll(body)
	_ = body.Close()
	return data, true, err
}

// unchunkRequest gives req its body with a Content-Length in place of chunked
// framing, so the request dump that the rules edit holds the plain body.
func unchunkRequest(req *http.Request) error {
	data, ok, err := readChunkedBody(req.TransferEncoding, req.Body)
	if !ok || err != nil {
		return err
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.TransferEncoding = nil
	req.ContentLength = int64(len(data))
	req.Header.Set("Content-Length", strconv.Itoa(len(data)))
	return nil
}

// unchunkResponse does the same for a response.
func unchunkResponse(resp *http.Response) error {
	data, ok, err := readChunkedBody(resp.TransferEncoding, resp.Body)
	if !ok || err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.TransferEncoding = nil
	resp.ContentLength = int64(len(data))
	resp.Header.Set("Content-Length", strconv.Itoa(len(data)))
	return nil
}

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
