package yaml

import (
	"io"
	"os"
	"strings"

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
	enc := yaml.NewEncoder(file, yaml.UseLiteralStyleIfMultiline(true), yaml.UseSingleQuote(true))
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
	if !ok || s.Value == "" || strings.ContainsAny(s.Value, "\n\r") {
		return q
	}
	switch s.Token.Type {
	case token.SingleQuoteType, token.DoubleQuoteType:
		return q
	}
	if strings.IndexFunc(s.Value, func(r rune) bool {
		return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
	}) >= 0 {
		s.Token = token.DoubleQuote(s.Value, s.Value, s.Token.Position)
		return q
	}
	if !strings.ContainsRune("0123456789+-.?", rune(s.Value[0])) {
		return q
	}
	s.Token = token.SingleQuote(s.Value, s.Value, s.Token.Position)
	return q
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
