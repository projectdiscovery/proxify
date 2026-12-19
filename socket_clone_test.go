package proxify

import (
	"testing"
	"time"
)

func TestSocketProxyOptionsCloneKeepsConnSettings(t *testing.T) {
	opts := &SocketProxyOptions{
		Timeout:    180 * time.Second,
		Verbosity:  2,
		OutputHex:  true,
		HTTPServer: "127.0.0.1:8080",
	}
	clone := opts.Clone()
	if clone.Timeout != opts.Timeout {
		t.Errorf("Timeout lost in clone: %v", clone.Timeout)
	}
	if clone.Verbosity != opts.Verbosity {
		t.Errorf("Verbosity lost in clone: %v", clone.Verbosity)
	}
	if clone.OutputHex != opts.OutputHex {
		t.Errorf("OutputHex lost in clone")
	}
}
