package protoraw

import (
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func tag(b []byte, num protowire.Number, typ protowire.Type) []byte {
	return protowire.AppendTag(b, num, typ)
}

func TestDecode(t *testing.T) {
	var inner []byte
	inner = tag(inner, 1, protowire.VarintType)
	inner = protowire.AppendVarint(inner, 7)

	var msg []byte
	msg = tag(msg, 1, protowire.BytesType)
	msg = protowire.AppendString(msg, "hello")
	msg = tag(msg, 2, protowire.VarintType)
	msg = protowire.AppendVarint(msg, 150)
	msg = tag(msg, 3, protowire.Fixed32Type)
	msg = protowire.AppendFixed32(msg, 1)
	msg = tag(msg, 4, protowire.Fixed64Type)
	msg = protowire.AppendFixed64(msg, 2)
	msg = tag(msg, 5, protowire.BytesType)
	msg = protowire.AppendBytes(msg, inner)
	msg = tag(msg, 6, protowire.BytesType)
	msg = protowire.AppendBytes(msg, []byte{0xff, 0x00})
	msg = tag(msg, 7, protowire.VarintType)
	msg = protowire.AppendVarint(msg, 1)
	msg = tag(msg, 7, protowire.VarintType)
	msg = protowire.AppendVarint(msg, 2)
	msg = tag(msg, 7, protowire.VarintType)
	msg = protowire.AppendVarint(msg, 3)

	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("well-formed message was rejected")
	}
	got, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"1":"hello","2":150,"3":1,"4":2,"5":{"1":7},"6":"/wA=","7":[1,2,3]}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestDecodeEmptyMessage(t *testing.T) {
	fields, ok := Decode(nil)
	if !ok || len(fields) != 0 {
		t.Fatalf("got %v, %v; want an empty message", fields, ok)
	}
}

func TestDecodeRejectsMalformed(t *testing.T) {
	for name, b := range map[string][]byte{
		"truncated varint":  {0x08, 0x80},
		"length past end":   {0x0a, 0x05, 'a'},
		"field number zero": {0x00, 0x01},
		"group":             {0x0b, 0x0c},
	} {
		if fields, ok := Decode(b); ok {
			t.Errorf("%s: decoded %v", name, fields)
		}
	}
}

func TestDecodeBoundsNesting(t *testing.T) {
	var msg []byte
	for range maxDepth + 8 {
		var outer []byte
		outer = tag(outer, 1, protowire.BytesType)
		msg = protowire.AppendBytes(outer, msg)
	}
	if _, ok := Decode(msg); !ok {
		t.Fatal("deeply nested message was rejected instead of cut off")
	}
}
