package proxify

import (
	"strings"

	"github.com/projectdiscovery/fastdialer/fastdialer/ja3"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/utils/errkit"
)

// isMirror reports whether the -tls-impersonate value asks to replay each
// client's own ClientHello upstream.
func isMirror(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "mirror")
}

// parseImpersonate maps a -tls-impersonate value to a fastdialer strategy.
// An invalid JA3 string is an error rather than a silent fallback, so the
// proxy never sends a fingerprint other than the one asked for.
func parseImpersonate(value string) (impersonate.Strategy, *impersonate.Identity, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "chrome":
		return impersonate.Chrome, nil, nil
	case "random":
		return impersonate.Random, nil, nil
	}
	spec, err := ja3.ParseWithJa3(value)
	if err != nil {
		return impersonate.None, nil, errkit.Wrap(err, "invalid -tls-impersonate value, expected chrome, random, mirror or a ja3 full string")
	}
	identity := impersonate.Identity(*spec)
	return impersonate.Custom, &identity, nil
}
