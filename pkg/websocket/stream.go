// Package websocket decodes the messages of one direction of a relayed
// WebSocket connection (RFC 6455) without altering the bytes.
package websocket

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
)

// Opcode is the type of a WebSocket frame.
type Opcode byte

const (
	OpContinuation Opcode = 0x0
	OpText         Opcode = 0x1
	OpBinary       Opcode = 0x2
	OpClose        Opcode = 0x8
	OpPing         Opcode = 0x9
	OpPong         Opcode = 0xA
)

func (o Opcode) String() string {
	switch o {
	case OpText:
		return "text"
	case OpBinary:
		return "binary"
	case OpClose:
		return "close"
	case OpPing:
		return "ping"
	case OpPong:
		return "pong"
	}
	return "unknown"
}

// Message is a complete, unmasked and decompressed WebSocket message.
type Message struct {
	Opcode  Opcode
	Payload []byte
}

// MaxMessageSize bounds the memory one direction may hold for a message.
// Larger messages stop decoding for that direction; the relay is unaffected.
const MaxMessageSize = 1 << 20

var errTooLarge = errors.New("websocket message exceeds the decode limit")

// deflateTail completes a permessage-deflate payload (RFC 7692 section 7.2.2).
var deflateTail = []byte{0x00, 0x00, 0xff, 0xff}

// Deflate describes permessage-deflate as negotiated for one direction.
type Deflate struct {
	Enabled bool
	// ContextTakeover means the sender reuses its window across messages.
	ContextTakeover bool
}

// NegotiatedDeflate reads permessage-deflate from the server's handshake
// response. Each direction keeps its window unless the matching
// *_no_context_takeover parameter is present.
func NegotiatedDeflate(h http.Header) (client, server Deflate) {
	for _, ext := range h.Values("Sec-WebSocket-Extensions") {
		for _, offer := range strings.Split(ext, ",") {
			params := strings.Split(offer, ";")
			if strings.TrimSpace(params[0]) != "permessage-deflate" {
				continue
			}
			client = Deflate{Enabled: true, ContextTakeover: true}
			server = Deflate{Enabled: true, ContextTakeover: true}
			for _, p := range params[1:] {
				switch strings.TrimSpace(strings.SplitN(p, "=", 2)[0]) {
				case "client_no_context_takeover":
					client.ContextTakeover = false
				case "server_no_context_takeover":
					server.ContextTakeover = false
				}
			}
			return client, server
		}
	}
	return client, server
}

// Stream decodes the frames of one direction. Feed it every byte in order.
type Stream struct {
	deflate   Deflate
	onMessage func(Message)

	buf        []byte
	msg        []byte
	msgOpcode  Opcode
	compressed bool
	window     []byte
	failed     bool
}

// NewStream returns a Stream that calls onMessage for each complete message.
func NewStream(deflate Deflate, onMessage func(Message)) *Stream {
	return &Stream{deflate: deflate, onMessage: onMessage}
}

// Feed consumes relayed bytes. Once the stream cannot be decoded it ignores
// further input, since frame boundaries can no longer be trusted.
func (s *Stream) Feed(b []byte) {
	if s.failed {
		return
	}
	s.buf = append(s.buf, b...)
	for {
		n, err := s.next()
		if err != nil {
			s.fail()
			return
		}
		if n == 0 {
			return
		}
		s.buf = s.buf[n:]
	}
}

func (s *Stream) fail() {
	s.failed = true
	s.buf, s.msg, s.window = nil, nil, nil
}

// next decodes one frame from buf and returns its length, or 0 if the frame
// is incomplete.
func (s *Stream) next() (int, error) {
	if len(s.buf) < 2 {
		return 0, nil
	}
	fin := s.buf[0]&0x80 != 0
	rsv1 := s.buf[0]&0x40 != 0
	op := Opcode(s.buf[0] & 0x0f)
	masked := s.buf[1]&0x80 != 0
	length := uint64(s.buf[1] & 0x7f)
	pos := 2
	switch length {
	case 126:
		if len(s.buf) < pos+2 {
			return 0, nil
		}
		length = uint64(binary.BigEndian.Uint16(s.buf[pos:]))
		pos += 2
	case 127:
		if len(s.buf) < pos+8 {
			return 0, nil
		}
		length = binary.BigEndian.Uint64(s.buf[pos:])
		pos += 8
	}
	if length > MaxMessageSize {
		return 0, errTooLarge
	}
	var key []byte
	if masked {
		if len(s.buf) < pos+4 {
			return 0, nil
		}
		key = s.buf[pos : pos+4]
		pos += 4
	}
	end := pos + int(length)
	if len(s.buf) < end {
		return 0, nil
	}
	// Unmasking in place is safe: the frame is consumed from buf right after.
	payload := s.buf[pos:end]
	if key != nil {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}

	if op >= OpClose {
		s.onMessage(Message{Opcode: op, Payload: bytes.Clone(payload)})
		return end, nil
	}
	if op != OpContinuation {
		s.msg = s.msg[:0]
		s.msgOpcode = op
		s.compressed = rsv1 && s.deflate.Enabled
	}
	if len(s.msg)+len(payload) > MaxMessageSize {
		return 0, errTooLarge
	}
	s.msg = append(s.msg, payload...)
	if !fin {
		return end, nil
	}
	data := bytes.Clone(s.msg)
	if s.compressed {
		var err error
		if data, err = s.inflate(data); err != nil {
			return 0, err
		}
	}
	s.onMessage(Message{Opcode: s.msgOpcode, Payload: data})
	return end, nil
}

// inflate decompresses one message, seeding the window with earlier output
// when the sender keeps its context between messages.
func (s *Stream) inflate(data []byte) ([]byte, error) {
	r := flate.NewReaderDict(io.MultiReader(bytes.NewReader(data), bytes.NewReader(deflateTail)), s.window)
	out, err := io.ReadAll(io.LimitReader(r, MaxMessageSize+1))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if len(out) > MaxMessageSize {
		return nil, errTooLarge
	}
	if s.deflate.ContextTakeover {
		s.window = append(s.window, out...)
		if over := len(s.window) - 32*1024; over > 0 {
			s.window = s.window[over:]
		}
	}
	return out, nil
}
