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

// numberLikeQuoter quotes plain scalars that start like a number, a date or a
// time: go-yaml leaves values such as 08, 02138 or 12:30:00 plain, and YAML
// readers then load them as numbers.
type numberLikeQuoter struct{}

func (q numberLikeQuoter) Visit(node ast.Node) ast.Visitor {
	s, ok := node.(*ast.StringNode)
	// The encoder keeps the printed form in Value, so a value it already
	// quoted starts with a quote and is left alone.
	if ok && s.Value != "" && !strings.ContainsAny(s.Value, "\n\r") &&
		strings.ContainsRune("0123456789+-.", rune(s.Value[0])) {
		s.Value = "'" + strings.ReplaceAll(s.Value, "'", "''") + "'"
		s.Token = token.New(s.Value, s.Value, s.Token.Position)
	}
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
