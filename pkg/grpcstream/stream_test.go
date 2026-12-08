package grpcstream

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"reflect"
	"testing"
)

func frame(compressed bool, payload []byte) []byte {
	b := make([]byte, 5, 5+len(payload))
	if compressed {
		b[0] = 1
	}
	binary.BigEndian.PutUint32(b[1:], uint32(len(payload)))
	return append(b, payload...)
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func collect(encoding string) (*Stream, *[]Message) {
	var got []Message
	return NewStream(encoding, func(m Message) { got = append(got, m) }), &got
}

func TestStreamSplitsMessagesAcrossReads(t *testing.T) {
	s, got := collect("")
	data := append(frame(false, []byte("first")), frame(false, []byte("second"))...)
	data = append(data, frame(false, nil)...)
	// One byte at a time covers headers and payloads split across reads.
	for i := range data {
		s.Feed(data[i : i+1])
	}
	want := []Message{
		{Length: 5, Payload: []byte("first")},
		{Length: 6, Payload: []byte("second")},
		{Length: 0, Payload: []byte{}},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v\nwant %+v", *got, want)
	}
}

func TestStreamDecompressesGzip(t *testing.T) {
	s, got := collect("gzip")
	s.Feed(frame(true, gzipped(t, []byte("hello"))))
	want := []Message{{Length: 5, Payload: []byte("hello")}}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
}

func TestStreamKeepsUnknownCompression(t *testing.T) {
	s, got := collect("snappy")
	s.Feed(frame(true, []byte("opaque")))
	want := []Message{{Compressed: true, Length: 6, Payload: []byte("opaque")}}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
}

func TestStreamReportsOversizedMessagesAndContinues(t *testing.T) {
	s, got := collect("")
	big := bytes.Repeat([]byte("x"), MaxMessageSize+1)
	s.Feed(frame(false, big))
	s.Feed(frame(false, []byte("after")))
	want := []Message{
		{Length: MaxMessageSize + 1, Truncated: true},
		{Length: 5, Payload: []byte("after")},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %d messages %+v", len(*got), (*got)[len(*got)-1])
	}
}

func TestStreamKeepsUndecodableCompressedData(t *testing.T) {
	s, got := collect("gzip")
	s.Feed(frame(true, []byte("not gzip")))
	s.Feed(frame(false, []byte("next")))
	want := []Message{
		{Compressed: true, Length: 8, Payload: []byte("not gzip")},
		{Length: 4, Payload: []byte("next")},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
}

func TestStreamBoundsDecompressedSize(t *testing.T) {
	s, got := collect("gzip")
	bomb := gzipped(t, make([]byte, MaxMessageSize+1))
	s.Feed(frame(true, bomb))
	want := []Message{{Compressed: true, Length: int64(len(bomb)), Truncated: true}}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
}

func TestStreamHandlesHighBitUint32Length(t *testing.T) {
	s, got := collect("")
	const huge uint32 = 0x80000001
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[1:], huge)
	s.Feed(hdr[:])
	// Feeding bytes belonging to the skipped oversized message must stay in skip mode.
	s.Feed(frame(false, []byte("ignored")))
	want := []Message{{Length: int64(huge), Truncated: true}}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
}

func TestStreamNormalizesEncoding(t *testing.T) {
	s, got := collect(" GZIP ")
	s.Feed(frame(true, gzipped(t, []byte("hello"))))
	want := []Message{{Length: 5, Payload: []byte("hello")}}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
}
