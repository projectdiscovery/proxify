// Package protoraw decodes protobuf messages without their schema.
package protoraw

import (
	"encoding/base64"
	"strconv"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

// maxDepth bounds recursion into nested messages, since every
// length-delimited field may hold one.
const maxDepth = 32

// maxFields bounds the total number of fields decoded from one message.
const maxFields = 1024

// Decode returns the fields of a protobuf message keyed by field number, or
// false when b is not a well-formed message.
//
// Without the schema the wire types are all that is known: varints and fixed
// values are unsigned numbers, and a length-delimited field is shown as text
// when it is printable, as a nested message when it parses as one, and as
// base64 otherwise. Repeated fields become arrays. At most maxFields fields
// are decoded across the message tree.
func Decode(b []byte) (map[string]any, bool) {
	remaining := maxFields
	return decode(b, 0, &remaining)
}

func decode(b []byte, depth int, remaining *int) (map[string]any, bool) {
	if depth >= maxDepth {
		return nil, false
	}
	fields := map[string]any{}
	for len(b) > 0 {
		if *remaining <= 0 {
			return fields, true
		}
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, false
		}
		b = b[n:]
		*remaining--
		var value any
		switch typ {
		case protowire.VarintType:
			var v uint64
			v, n = protowire.ConsumeVarint(b)
			value = v
		case protowire.Fixed32Type:
			var v uint32
			v, n = protowire.ConsumeFixed32(b)
			value = v
		case protowire.Fixed64Type:
			var v uint64
			v, n = protowire.ConsumeFixed64(b)
			value = v
		case protowire.BytesType:
			var v []byte
			v, n = protowire.ConsumeBytes(b)
			if n >= 0 {
				value = bytesValue(v, depth, remaining)
			}
		case protowire.StartGroupType:
			var v []byte
			v, n = protowire.ConsumeGroup(num, b)
			if n >= 0 {
				if msg, ok := decode(v, depth+1, remaining); ok {
					value = msg
				} else {
					value = base64.StdEncoding.EncodeToString(v)
				}
			}
		default:
			// An end group without a matching start group is malformed.
			return nil, false
		}
		if n < 0 {
			return nil, false
		}
		b = b[n:]
		add(fields, num, value)
	}
	return fields, true
}

func add(fields map[string]any, num protowire.Number, value any) {
	key := strconv.Itoa(int(num))
	switch prev := fields[key].(type) {
	case nil:
		fields[key] = value
	case []any:
		fields[key] = append(prev, value)
	default:
		fields[key] = []any{prev, value}
	}
}

func bytesValue(b []byte, depth int, remaining *int) any {
	if len(b) > 0 && *remaining > 0 && startsControl(b) {
		if msg, ok := decode(b, depth+1, remaining); ok {
			return msg
		}
	}
	if isText(b) {
		return string(b)
	}
	if len(b) > 0 && *remaining > 0 && !startsControl(b) {
		if msg, ok := decode(b, depth+1, remaining); ok {
			return msg
		}
	}
	return base64.StdEncoding.EncodeToString(b)
}

func startsControl(b []byte) bool {
	r, _ := utf8.DecodeRune(b)
	return unicode.IsControl(r)
}

func isText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return false
		}
		b = b[size:]
	}
	return true
}
