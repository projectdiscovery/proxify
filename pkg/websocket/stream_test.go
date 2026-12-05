package websocket

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"net/http"
	"testing"
)

func frame(fin, rsv1 bool, op Opcode, payload []byte, mask bool) []byte {
	b0 := byte(op)
	if fin {
		b0 |= 0x80
	}
	if rsv1 {
		b0 |= 0x40
	}
	out := []byte{b0}
	var maskBit byte
	if mask {
		maskBit = 0x80
	}
	switch {
	case len(payload) < 126:
		out = append(out, maskBit|byte(len(payload)))
	case len(payload) <= 0xffff:
		out = append(out, maskBit|126)
		out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	default:
		out = append(out, maskBit|127)
		out = binary.BigEndian.AppendUint64(out, uint64(len(payload)))
	}
	if !mask {
		return append(out, payload...)
	}
	key := []byte{0x12, 0x34, 0x56, 0x78}
	out = append(out, key...)
	for i, c := range payload {
		out = append(out, c^key[i%4])
	}
	return out
}

func collect(t *testing.T, d Deflate, wire []byte) []Message {
	t.Helper()
	var got []Message
	s := NewStream(d, func(m Message) { got = append(got, m) })
	for i := range wire {
		s.Feed(wire[i : i+1])
	}
	return got
}

func TestStreamDecodesFramesSplitAcrossReads(t *testing.T) {
	long := bytes.Repeat([]byte("x"), 70000)
	var wire []byte
	wire = append(wire, frame(true, false, OpText, []byte("hello"), true)...)
	wire = append(wire, frame(false, false, OpBinary, []byte{1, 2}, true)...)
	wire = append(wire, frame(true, false, OpPing, []byte("p"), true)...)
	wire = append(wire, frame(true, false, OpContinuation, []byte{3}, true)...)
	wire = append(wire, frame(true, false, OpText, long, false)...)

	got := collect(t, Deflate{}, wire)
	want := []Message{
		{OpText, []byte("hello")},
		{OpPing, []byte("p")},
		{OpBinary, []byte{1, 2, 3}},
		{OpText, long},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d messages, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Opcode != want[i].Opcode || !bytes.Equal(got[i].Payload, want[i].Payload) {
			t.Fatalf("message %d = %s %q, want %s %q", i, got[i].Opcode, got[i].Payload, want[i].Opcode, want[i].Payload)
		}
	}
}

// compressor produces permessage-deflate payloads like a real endpoint.
type compressor struct {
	buf bytes.Buffer
	w   *flate.Writer
}

func (c *compressor) message(t *testing.T, takeover bool, p []byte) []byte {
	t.Helper()
	if c.w == nil || !takeover {
		c.buf.Reset()
		c.w, _ = flate.NewWriter(&c.buf, flate.BestSpeed)
	}
	c.buf.Reset()
	if _, err := c.w.Write(p); err != nil {
		t.Fatal(err)
	}
	if err := c.w.Flush(); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(bytes.Clone(c.buf.Bytes()), deflateTail)
}

func TestStreamInflatesCompressedMessages(t *testing.T) {
	for _, takeover := range []bool{true, false} {
		var c compressor
		msgs := [][]byte{[]byte("repeated payload repeated payload"), []byte("repeated payload again")}
		var wire []byte
		for _, m := range msgs {
			wire = append(wire, frame(true, true, OpText, c.message(t, takeover, m), false)...)
		}
		wire = append(wire, frame(true, false, OpText, []byte("plain"), false)...)

		got := collect(t, Deflate{Enabled: true, ContextTakeover: takeover}, wire)
		want := append(msgs, []byte("plain"))
		if len(got) != len(want) {
			t.Fatalf("takeover=%v: got %d messages, want %d", takeover, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i].Payload, want[i]) {
				t.Fatalf("takeover=%v: message %d = %q, want %q", takeover, i, got[i].Payload, want[i])
			}
		}
	}
}

func TestStreamStopsOnOversizedFrame(t *testing.T) {
	wire := frame(true, false, OpBinary, make([]byte, MaxMessageSize+1), false)
	wire = append(wire, frame(true, false, OpText, []byte("after"), false)...)
	var got []Message
	s := NewStream(Deflate{}, func(m Message) { got = append(got, m) })
	s.Feed(wire)
	if len(got) != 0 {
		t.Fatalf("decoded %d messages after an oversized frame", len(got))
	}
}

func TestNegotiatedDeflate(t *testing.T) {
	h := http.Header{}
	h.Add("Sec-WebSocket-Extensions", "permessage-deflate; client_no_context_takeover; server_max_window_bits=10")
	client, server := NegotiatedDeflate(h)
	if client != (Deflate{Enabled: true}) || server != (Deflate{Enabled: true, ContextTakeover: true}) {
		t.Fatalf("client=%+v server=%+v", client, server)
	}
	if c, s := NegotiatedDeflate(http.Header{}); c.Enabled || s.Enabled {
		t.Fatal("deflate enabled without the extension")
	}
}
