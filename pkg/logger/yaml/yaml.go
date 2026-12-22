package yaml

import (
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/printer"
	"github.com/goccy/go-yaml/token"
	"github.com/projectdiscovery/proxify/pkg/types"
)

// YamlMultiDocWriter is a writer for yaml multi doc
type YamlMultiDocWriter struct {
	f       *os.File
	enc     *yaml.Encoder
	written bool
}

// NewYamlMultiDocWriter creates a new yaml multi doc writer
func NewYamlMultiDocWriter(filePath string) (*YamlMultiDocWriter, error) {
	file, err := os.Create(filePath)
	if err != nil {
		return nil, err
	}
	enc := yaml.NewEncoder(file, yaml.UseLiteralStyleIfMultiline(true))
	return &YamlMultiDocWriter{f: file, enc: enc}, nil
}

// Write writes a http transaction to the file.
func (y *YamlMultiDocWriter) Write(data *types.HTTPRequestResponseLog) error {
	node, err := y.enc.EncodeToNode(data)
	if err != nil {
		return err
	}
	ast.Walk(numberLikeQuoter{}, node)
	if y.written {
		if _, err := io.WriteString(y.f, "---\n"); err != nil {
			return err
		}
	}
	y.written = true
	var p printer.Printer
	_, err = y.f.Write(p.PrintNode(node))
	return err
}

// numberLikeQuoter quotes plain scalars that would not parse back as the same
// string: values that start like a number, a date, a time or a YAML mapping
// key, and values with control characters. Nodes that are already quoted keep
// their quote style and escapes.
type numberLikeQuoter struct{}

func (q numberLikeQuoter) Visit(node ast.Node) ast.Visitor {
	s, ok := node.(*ast.StringNode)
	if !ok || s.Value == "" {
		return q
	}
	switch s.Token.Type {
	case token.SingleQuoteType, token.DoubleQuoteType:
		return q
	}
	if s.Token.Type == token.StringType && len(s.Value) >= 2 && s.Value[0] == '"' && s.Value[len(s.Value)-1] == '"' {
		if raw, err := strconv.Unquote(s.Value); err == nil {
			s.Value = raw
			if !hasControlCharacter(raw) {
				s.Token = token.SingleQuote(raw, raw, s.Token.Position)
				return q
			}
			s.Token = token.DoubleQuote(raw, raw, s.Token.Position)
			return q
		}
	}
	if strings.ContainsAny(s.Value, "\n\r") {
		if hasBlockControlCharacter(s.Value) {
			s.Token = token.DoubleQuote(s.Value, s.Value, s.Token.Position)
		}
		return q
	}
	if hasControlCharacter(s.Value) {
		s.Token = token.DoubleQuote(s.Value, s.Value, s.Token.Position)
		return q
	}
	if !strings.ContainsRune("0123456789+-.?", rune(s.Value[0])) {
		return q
	}
	s.Token = token.SingleQuote(s.Value, s.Value, s.Token.Position)
	return q
}

func hasControlCharacter(v string) bool {
	return hasUnprintable(v) || strings.IndexFunc(v, func(r rune) bool {
		return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
	}) >= 0
}

func hasBlockControlCharacter(v string) bool {
	return hasUnprintable(v) || strings.ContainsRune(v, '\r') || strings.HasPrefix(strings.TrimLeft(v, "\n"), "\t") || strings.HasPrefix(strings.TrimLeft(v, "\n"), " ") || strings.IndexFunc(v, func(r rune) bool {
		return (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f || (r >= 0x80 && r <= 0x9f)
	}) >= 0
}

// hasUnprintable reports invalid UTF-8 and characters that YAML readers reject
// or treat as line breaks, so they must be escaped in a double-quoted scalar.
func hasUnprintable(v string) bool {
	return !utf8.ValidString(v) || strings.ContainsAny(v, "\u2028\u2029\ufffe\uffff")
}

// Close closes the file writer.
func (y *YamlMultiDocWriter) Close() error {
	var err error
	if y.enc != nil {
		err = y.enc.Close()
	}
	if y.f != nil {
		if ferr := y.f.Close(); err == nil {
			err = ferr
		}
	}
	return err
}
