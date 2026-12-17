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

// maxFields bounds the number of distinct fields decoded from a message tree.
const maxFields = 1024

// maxValues bounds the total number of decoded values across a message tree,
// including repeated entries.
const maxValues = maxFields * 4

// Decode returns the fields of a protobuf message keyed by field number, or
// false when b is not a well-formed message.
//
// Without the schema the wire types are all that is known: varints and fixed
// values are unsigned numbers, and a length-delimited field is shown as text
// when it is printable, as a nested message when it parses as one, and as
// base64 otherwise. Repeated fields become arrays. At most maxFields distinct
// fields and maxValues values are decoded across the message tree, and the
// rest of the message is still checked for well-formedness.
func Decode(b []byte) (map[string]any, bool) {
	d := decoder{remaining: maxFields, values: maxValues}
	fields, rest, ok := d.message(b, 0, 0)
	if !ok || len(rest) != 0 {
		return nil, false
	}
	return fields, true
}

type decoder struct {
	remaining int
	values    int
	capped    bool
}

// message decodes fields until b ends, or until the group numbered end closes.
// It returns the bytes after the closing end group tag.
func (d *decoder) message(b []byte, depth int, end protowire.Number) (map[string]any, []byte, bool) {
	if depth >= maxDepth {
		return nil, nil, false
	}
	fields := map[string]any{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, nil, false
		}
		b = b[n:]
		if typ == protowire.EndGroupType {
			if end == 0 || num != end {
				return nil, nil, false
			}
			return fields, b, true
		}
		skip := d.capped
		if !skip {
			key := strconv.Itoa(int(num))
			if _, exists := fields[key]; !exists {
				d.remaining--
			}
			d.values--
		}
		if skip {
			n = protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return nil, nil, false
			}
			b = b[n:]
			continue
		}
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
				value = d.bytesValue(v, depth)
			}
		case protowire.StartGroupType:
			if depth+1 >= maxDepth {
				var v []byte
				v, n = protowire.ConsumeGroup(num, b)
				if n >= 0 {
					value = base64.StdEncoding.EncodeToString(v)
				}
			} else {
				var msg map[string]any
				var rest []byte
				var ok bool
				msg, rest, ok = d.message(b, depth+1, num)
				if !ok {
					return nil, nil, false
				}
				value = msg
				n = len(b) - len(rest)
			}
		default:
			// An end group without a matching start group is malformed.
			return nil, nil, false
		}
		if n < 0 {
			return nil, nil, false
		}
		b = b[n:]
		if d.remaining <= 0 || d.values <= 0 {
			d.capped = true
		}
		add(fields, num, value)
	}
	if end != 0 {
		return nil, nil, false
	}
	return fields, b, true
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

func (d *decoder) bytesValue(b []byte, depth int) any {
	tried := false
	if len(b) > 0 && d.remaining >= 0 && !d.capped && looksLikeMessage(b) {
		tried = true
		saved := *d
		if msg, rest, ok := d.message(b, depth+1, 0); ok && len(rest) == 0 {
			return msg
		}
		*d = saved
	}
	if isText(b) {
		return string(b)
	}
	if len(b) > 0 && d.remaining >= 0 && !d.capped && !tried {
		saved := *d
		if msg, rest, ok := d.message(b, depth+1, 0); ok && len(rest) == 0 {
			return msg
		}
		*d = saved
	}
	return base64.StdEncoding.EncodeToString(b)
}

// looksLikeMessage reports whether b probably starts a nested message rather
// than plain text, so the nested message is tried before the text check.
func looksLikeMessage(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	r, _ := utf8.DecodeRune(b)
	if unicode.IsControl(r) {
		return true
	}
	if unicode.IsSpace(r) {
		return false
	}
	num, typ, n := protowire.ConsumeTag(b)
	if n != 1 || num == 0 {
		return false
	}
	// Printable text often parses as varint or fixed fields ("en-US" is field
	// 12 as fixed32) or groups ("34" is a short group pair, "shot" is a group
	// holding a varint), so only a length-delimited first field or a group
	// holding a length-delimited or group field is taken as a sign of a message.
	switch typ {
	case protowire.BytesType:
		return true
	case protowire.StartGroupType:
		group, n := protowire.ConsumeGroup(num, b[n:])
		if n < 0 || len(group) == 0 {
			return false
		}
		_, inner, m := protowire.ConsumeTag(group)
		return m > 0 && (inner == protowire.BytesType || inner == protowire.StartGroupType)
	default:
		return false
	}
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
