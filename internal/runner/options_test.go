package runner

import (
	"strings"
	"testing"
)

func TestValidateRejectsTransparentWithDomainLists(t *testing.T) {
	for name, options := range map[string]*Options{
		"passthrough": {Transparent: true, PassThrough: []string{"pinned.example.com"}},
		"inspect":     {Transparent: true, Inspect: []string{"api.example.com"}},
	} {
		err := options.validate()
		if err == nil || !strings.Contains(err.Error(), "-transparent") {
			t.Errorf("%s: err = %v, want a -transparent conflict", name, err)
		}
	}
	if err := (&Options{Transparent: true}).validate(); err != nil {
		t.Fatalf("-transparent alone: %v", err)
	}
}
