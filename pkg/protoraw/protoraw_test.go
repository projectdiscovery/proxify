package protoraw

import (
	"encoding/json"
	"strconv"
	"strings"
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
		"truncated varint":        {0x08, 0x80},
		"length past end":         {0x0a, 0x05, 'a'},
		"field number zero":       {0x00, 0x01},
		"mismatched group end":    {0x0b, 0x08, 0x01, 0x14},
		"unmatched group end tag": {0x0c},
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
	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("deeply nested message was rejected instead of cut off")
	}
	var v any = fields
	for range maxDepth {
		m, _ := v.(map[string]any)
		v = m["1"]
	}
	if _, ok := v.(string); !ok {
		t.Fatalf("level %d was decoded, want base64: %v", maxDepth, v)
	}
}

func TestDecodeGroups(t *testing.T) {
	for name, tc := range map[string]struct {
		msg  []byte
		want string
	}{
		"empty group": {
			msg:  []byte{0x0b, 0x0c},
			want: `{"1":{}}`,
		},
		"group with varint": {
			msg:  []byte{0x0b, 0x08, 0x01, 0x0c},
			want: `{"1":{"1":1}}`,
		},
		"field and group": {
			msg:  []byte{0x08, 0x05, 0x13, 0x08, 0x07, 0x14},
			want: `{"1":5,"2":{"1":7}}`,
		},
	} {
		fields, ok := Decode(tc.msg)
		if !ok {
			t.Errorf("%s: well-formed message was rejected", name)
			continue
		}
		got, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

func TestDecodeCapsFields(t *testing.T) {
	var msg []byte
	for range maxFields * 4 {
		msg = append(msg, 0x0a, 0x02, 0x08, 0x00)
	}
	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("well-formed message was rejected")
	}
	count := 0
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, child := range v {
				count++
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	walk(fields)
	if count != maxFields {
		t.Fatalf("decoded %d fields, want %d", count, maxFields)
	}
}

func TestDecodeNestedMessageWithLeadingString(t *testing.T) {
	for _, value := range []string{
		"0123456789",
		"01234567890123456789012345678901",
		"550e8400-e29b-41d4-a716-446655440000",
	} {
		var inner []byte
		inner = tag(inner, 1, protowire.BytesType)
		inner = protowire.AppendString(inner, value)
		var msg []byte
		msg = tag(msg, 1, protowire.BytesType)
		msg = protowire.AppendBytes(msg, inner)

		fields, ok := Decode(msg)
		if !ok {
			t.Fatalf("well-formed message with a %d byte string was rejected", len(value))
		}
		got, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		want := `{"1":{"1":"` + value + `"}}`
		if string(got) != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
}

func TestDecodeStopsAtFieldCap(t *testing.T) {
	var msg []byte
	for i := 1; i < maxFields; i++ {
		msg = tag(msg, protowire.Number(i), protowire.VarintType)
		msg = protowire.AppendVarint(msg, 1)
	}
	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("message below the cap was rejected")
	}
	if len(fields) != maxFields-1 {
		t.Fatalf("message below the cap decoded %d fields, want %d", len(fields), maxFields-1)
	}

	msg = tag(msg, maxFields, protowire.VarintType)
	msg = protowire.AppendVarint(msg, 1)
	fields, ok = Decode(msg)
	if !ok {
		t.Fatal("well-formed capped message was rejected")
	}
	if len(fields) != maxFields {
		t.Fatalf("capped message decoded %d fields, want %d", len(fields), maxFields)
	}

	msg = tag(msg, maxFields+1, protowire.VarintType)
	msg = protowire.AppendVarint(msg, 9)
	fields, ok = Decode(msg)
	if !ok {
		t.Fatal("well-formed message past the cap was rejected")
	}
	if len(fields) != maxFields {
		t.Fatalf("decoded %d fields past the cap, want %d", len(fields), maxFields)
	}
	if _, ok := fields[strconv.Itoa(maxFields+1)]; ok {
		t.Fatal("decoded a field past the cap")
	}

	msg = append(msg, 0x80)
	if fields, ok := Decode(msg); ok {
		t.Fatalf("accepted malformed tail after the cap: %v", fields)
	}
}

func TestDecodeKeepsRepeatedFields(t *testing.T) {
	t.Run("scalars", func(t *testing.T) {
		var msg []byte
		for range 1100 {
			msg = tag(msg, 1, protowire.VarintType)
			msg = protowire.AppendVarint(msg, 1)
		}
		msg = tag(msg, 2, protowire.VarintType)
		msg = protowire.AppendVarint(msg, 9)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		vals, _ := fields["1"].([]any)
		if len(vals) != 1100 {
			t.Fatalf("decoded %d field 1 values, want 1100", len(vals))
		}
		if fields["2"] != uint64(9) {
			t.Fatalf("field 2 = %v, want 9", fields["2"])
		}
	})

	t.Run("failed nested attempts", func(t *testing.T) {
		var msg []byte
		probes := maxFields + 100
		for range probes {
			msg = tag(msg, 1, protowire.BytesType)
			msg = protowire.AppendString(msg, "\nhello")
		}
		msg = tag(msg, 2, protowire.VarintType)
		msg = protowire.AppendVarint(msg, 9)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		vals, _ := fields["1"].([]any)
		if len(vals) != probes {
			t.Fatalf("decoded %d field 1 values, want %d", len(vals), probes)
		}
		for i, v := range vals {
			if v != "\nhello" {
				t.Fatalf("field 1 value %d = %q, want text", i, v)
			}
		}
		if fields["2"] != uint64(9) {
			t.Fatalf("field 2 = %v, want 9", fields["2"])
		}
	})

	t.Run("submessages", func(t *testing.T) {
		var inner []byte
		inner = tag(inner, 1, protowire.VarintType)
		inner = protowire.AppendVarint(inner, 7)
		inner = tag(inner, 2, protowire.VarintType)
		inner = protowire.AppendVarint(inner, 2)
		var msg []byte
		for range 342 {
			msg = tag(msg, 1, protowire.BytesType)
			msg = protowire.AppendBytes(msg, inner)
		}
		msg = tag(msg, 2, protowire.VarintType)
		msg = protowire.AppendVarint(msg, 9)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		vals, _ := fields["1"].([]any)
		if len(vals) != 342 {
			t.Fatalf("decoded %d submessages, want 342", len(vals))
		}
		for i, v := range vals {
			inner, ok := v.(map[string]any)
			if !ok || inner["1"] != uint64(7) || inner["2"] != uint64(2) {
				t.Fatalf("submessage %d = %#v, want fields 1 and 2", i, v)
			}
		}
		if fields["2"] != uint64(9) {
			t.Fatalf("field 2 = %v, want 9", fields["2"])
		}
	})

	t.Run("repeated scalars cap", func(t *testing.T) {
		var msg []byte
		for range maxValues * 2 {
			msg = append(msg, 0x08, 0x01)
		}
		msg = tag(msg, 2, protowire.VarintType)
		msg = protowire.AppendVarint(msg, 9)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		vals, _ := fields["1"].([]any)
		if len(vals) != maxValues {
			t.Fatalf("decoded %d field 1 values, want %d", len(vals), maxValues)
		}
		if _, ok := fields["2"]; ok {
			t.Fatalf("decoded field past the value cap: %v", fields["2"])
		}
	})

	t.Run("empty groups cap", func(t *testing.T) {
		var msg []byte
		for range maxValues * 2 {
			msg = append(msg, 0x0b, 0x0c)
		}
		msg = tag(msg, 2, protowire.VarintType)
		msg = protowire.AppendVarint(msg, 9)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		vals, _ := fields["1"].([]any)
		if len(vals) != maxValues {
			t.Fatalf("decoded %d empty groups, want %d", len(vals), maxValues)
		}
		if _, ok := fields["2"]; ok {
			t.Fatalf("decoded field past the value cap: %v", fields["2"])
		}
	})

	t.Run("malformed tail after cap", func(t *testing.T) {
		var msg []byte
		for range maxValues {
			msg = append(msg, 0x08, 0x01)
		}
		msg = append(msg, 0x10, 0x80)
		if fields, ok := Decode(msg); ok {
			t.Fatalf("accepted malformed tail after the cap: %v", fields)
		}
	})

	t.Run("nested values cap", func(t *testing.T) {
		var inner []byte
		for range 5 {
			inner = tag(inner, 1, protowire.VarintType)
			inner = protowire.AppendVarint(inner, 1)
		}
		var msg []byte
		for range 700 {
			msg = tag(msg, 1, protowire.BytesType)
			msg = protowire.AppendBytes(msg, inner)
		}
		msg = tag(msg, 2, protowire.VarintType)
		msg = protowire.AppendVarint(msg, 9)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		count := 0
		var walk func(any)
		walk = func(v any) {
			switch v := v.(type) {
			case map[string]any:
				for _, child := range v {
					switch child := child.(type) {
					case []any:
						for _, item := range child {
							count++
							walk(item)
						}
					default:
						count++
						walk(child)
					}
				}
			}
		}
		walk(fields)
		if count != maxValues {
			t.Fatalf("decoded %d values, want %d", count, maxValues)
		}
		if _, ok := fields["2"]; ok {
			t.Fatalf("decoded field past the value cap: %v", fields["2"])
		}
	})
}

func TestDecodeLastValueKeepsNestedDecoding(t *testing.T) {
	var inner []byte
	inner = tag(inner, 1, protowire.VarintType)
	inner = protowire.AppendVarint(inner, 7)

	t.Run("submessage", func(t *testing.T) {
		var msg []byte
		for range maxValues - 1 {
			msg = append(msg, 0x08, 0x01)
		}
		msg = tag(msg, 2, protowire.BytesType)
		msg = protowire.AppendBytes(msg, inner)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		got, ok := fields["2"].(map[string]any)
		if !ok || got["1"] != uint64(7) {
			t.Fatalf("last submessage = %#v, want map with field 1 = 7", fields["2"])
		}
	})

	t.Run("group", func(t *testing.T) {
		var msg []byte
		for range maxValues - 1 {
			msg = append(msg, 0x08, 0x01)
		}
		msg = tag(msg, 2, protowire.StartGroupType)
		msg = append(msg, inner...)
		msg = tag(msg, 2, protowire.EndGroupType)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatal("well-formed message was rejected")
		}
		got, ok := fields["2"].(map[string]any)
		if !ok || got["1"] != uint64(7) {
			t.Fatalf("last group = %#v, want map with field 1 = 7", fields["2"])
		}
	})
}

func TestDecodeNestedGroupMessage(t *testing.T) {
	inner := tag(nil, 5, protowire.StartGroupType)
	inner = tag(inner, 1, protowire.BytesType)
	inner = protowire.AppendString(inner, strings.Repeat("a", 32))
	inner = tag(inner, 5, protowire.EndGroupType)
	var msg []byte
	msg = tag(msg, 1, protowire.BytesType)
	msg = protowire.AppendBytes(msg, inner)

	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("well-formed message was rejected")
	}
	got, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"1":{"5":{"1":"` + strings.Repeat("a", 32) + `"}}}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestDecodeNestedGroupWithPrintableTag(t *testing.T) {
	const uuid = "550e8400-e29b-41d4-a716-446655440000"
	inner := tag(nil, 4, protowire.StartGroupType)
	inner = tag(inner, 4, protowire.BytesType)
	inner = protowire.AppendString(inner, uuid)
	inner = tag(inner, 4, protowire.EndGroupType)
	var msg []byte
	msg = tag(msg, 1, protowire.BytesType)
	msg = protowire.AppendBytes(msg, inner)

	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("well-formed message was rejected")
	}
	got, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"1":{"4":{"4":"` + uuid + `"}}}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestDecodeNestedMessageWithPrintableTag(t *testing.T) {
	var inner []byte
	inner = tag(inner, 4, protowire.BytesType)
	inner = protowire.AppendString(inner, "550e8400-e29b-41d4-a716-44665544")
	var msg []byte
	msg = tag(msg, 1, protowire.BytesType)
	msg = protowire.AppendBytes(msg, inner)

	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("well-formed message was rejected")
	}
	got, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"1":{"4":"550e8400-e29b-41d4-a716-44665544"}}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestDecodeNestedMessageWithHighFieldTag(t *testing.T) {
	var inner []byte
	inner = tag(inner, 16, protowire.VarintType)
	inner = protowire.AppendVarint(inner, 7)
	var msg []byte
	msg = tag(msg, 1, protowire.BytesType)
	msg = protowire.AppendBytes(msg, inner)

	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("well-formed message was rejected")
	}
	got, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"1":{"16":7}}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestDecodeBoundsGroupNesting(t *testing.T) {
	msg := []byte{0x08, 0x01}
	for range maxDepth + 8 {
		outer := []byte{0x0b}
		outer = append(outer, msg...)
		outer = append(outer, 0x0c)
		msg = outer
	}
	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("deeply nested group was rejected instead of cut off")
	}
	var v any = fields
	for depth := 0; depth < maxDepth; depth++ {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("level %d = %T, want a map", depth, v)
		}
		v = m["1"]
	}
	if _, ok := v.(string); !ok {
		t.Fatalf("level %d = %T, want base64", maxDepth, v)
	}
}

func TestDecodeGroupRespectsCap(t *testing.T) {
	var msg []byte
	msg = append(msg, 0x0b)
	for i := 1; i <= maxFields*2; i++ {
		msg = tag(msg, protowire.Number(i), protowire.VarintType)
		msg = protowire.AppendVarint(msg, 1)
	}
	msg = append(msg, 0x0c)
	fields, ok := Decode(msg)
	if !ok {
		t.Fatal("well-formed group was rejected")
	}
	count := 0
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, child := range v {
				count++
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	walk(fields)
	if count != maxFields {
		t.Fatalf("decoded %d fields, want %d", count, maxFields)
	}
}

func TestIsTextDoesNotCopy(t *testing.T) {
	b := []byte("hello world this is a text field with printable ascii")
	if allocs := testing.AllocsPerRun(100, func() { isText(b) }); allocs != 0 {
		t.Fatalf("isText allocated %v times, want 0", allocs)
	}
}

func TestDecodeKeepsShortTextAsText(t *testing.T) {
	for _, value := range []string{"en-US", "8080", "haha", "abcdefghi", "34", "ST", "CD", "cd", "st", "shot", "spot"} {
		var msg []byte
		msg = tag(msg, 1, protowire.BytesType)
		msg = protowire.AppendString(msg, value)
		fields, ok := Decode(msg)
		if !ok {
			t.Fatalf("%q: well-formed message was rejected", value)
		}
		if got, _ := fields["1"].(string); got != value {
			t.Errorf("%q decoded as %#v, want text", value, fields["1"])
		}
	}
}
