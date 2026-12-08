// Package grpcstream splits one direction of a gRPC call into its messages
// without altering the bytes.
package grpcstream

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"strings"
)

// MaxMessageSize bounds the memory held for one message. Larger messages are
// reported without a payload and skipped.
const MaxMessageSize = 1 << 20

// Message is one length-prefixed gRPC message.
type Message struct {
	// Compressed is set when the payload is still compressed because the
	// encoding is unknown or the data did not decompress.
	Compressed bool
	// Truncated is set when the payload was too large to keep.
	Truncated bool
	// Length is the size of the payload as reported.
	Length  int64
	Payload []byte
}

// headerSize is the compressed flag plus the big-endian payload length.
const headerSize = 5

// Stream decodes messages from the bytes fed to it.
type Stream struct {
	encoding  string
	onMessage func(Message)

	header     []byte
	compressed bool
	length     int
	// payload is non-nil while a message is being collected.
	payload []byte
	// skip counts the bytes left of a message too large to keep.
	skip int64
}

// NewStream returns a stream for a body sent with the given grpc-encoding.
func NewStream(encoding string, onMessage func(Message)) *Stream {
	return &Stream{encoding: strings.ToLower(strings.TrimSpace(encoding)), onMessage: onMessage}
}

// Feed consumes the next bytes of the body.
func (s *Stream) Feed(b []byte) {
	for len(b) > 0 {
		switch {
		case s.skip > 0:
			n := int(min(s.skip, int64(len(b))))
			s.skip -= int64(n)
			b = b[n:]
		case s.payload != nil:
			n := min(s.length-len(s.payload), len(b))
			s.payload = append(s.payload, b[:n]...)
			b = b[n:]
			if len(s.payload) == s.length {
				s.emit()
			}
		default:
			n := min(headerSize-len(s.header), len(b))
			s.header = append(s.header, b[:n]...)
			b = b[n:]
			if len(s.header) == headerSize {
				s.start()
			}
		}
	}
}

func (s *Stream) start() {
	s.compressed = s.header[0]&1 == 1
	rawLen := binary.BigEndian.Uint32(s.header[1:])
	s.header = s.header[:0]
	if rawLen > MaxMessageSize {
		s.onMessage(Message{Compressed: s.compressed, Truncated: true, Length: int64(rawLen)})
		s.skip = int64(rawLen)
		return
	}
	s.length = int(rawLen)
	s.payload = make([]byte, 0, s.length)
	if s.length == 0 {
		s.emit()
	}
}

func (s *Stream) emit() {
	msg := Message{Length: int64(s.length), Payload: s.payload}
	s.payload = nil
	if !s.compressed {
		s.onMessage(msg)
		return
	}
	msg.Compressed = true
	if s.encoding == "gzip" {
		plain, truncated, err := gunzip(msg.Payload)
		switch {
		case truncated:
			msg.Payload, msg.Truncated = nil, true
		case err == nil:
			msg = Message{Length: int64(len(plain)), Payload: plain}
		}
	}
	s.onMessage(msg)
}

// gunzip decompresses at most MaxMessageSize bytes.
func gunzip(b []byte) (plain []byte, truncated bool, err error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = r.Close() }()
	plain, err = io.ReadAll(io.LimitReader(r, MaxMessageSize+1))
	if err != nil {
		return nil, false, err
	}
	if len(plain) > MaxMessageSize {
		return nil, true, nil
	}
	return plain, false, nil
}
