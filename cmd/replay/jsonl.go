package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/proxify"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func runJSONL(path, proxy string, rules requestRules) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	transport := &http.Transport{
		// Replay targets the hosts that were captured, often through a MITM proxy.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	if proxy != "" {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return err
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	client := &http.Client{
		Transport: transport,
		// Redirects were captured as separate requests and replay on their own.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return replayJSONL(f, client, os.Stdout, rules)
}

// requestRules selects and edits requests before they are sent, with the same
// DSL as proxify's -request-dsl and -request-match-replace-dsl.
type requestRules struct {
	filter       []string
	matchReplace []string
}

// validate rejects expressions that do not compile, before any request is sent.
func (r requestRules) validate() error {
	for _, expr := range append(slices.Clone(r.filter), r.matchReplace...) {
		if _, err := govaluate.NewEvaluableExpressionWithFunctions(expr, dsl.DefaultHelperFunctions); err != nil {
			return fmt.Errorf("invalid expression %q: %w", expr, err)
		}
	}
	return nil
}

// apply reports whether req should be sent, after editing it in place.
func (r requestRules) apply(req *http.Request) (bool, error) {
	if len(r.filter) > 0 || len(r.matchReplace) > 0 {
		// An absolute request line keeps the target in the dump the rules
		// edit, so they can also send the request to another host.
		req.RequestURI = req.URL.String()
		defer func() { req.RequestURI = "" }()
	}
	if len(r.filter) > 0 {
		// A filter on a header fails on requests without it; like proxify,
		// treat that as a non-match instead of stopping the replay.
		matched, err := proxify.MatchRequestDSL(req, r.filter)
		if err != nil {
			gologger.Warning().Msgf("Could not evaluate request dsl: %s\n", err)
		}
		if !matched {
			return false, nil
		}
	}
	if len(r.matchReplace) > 0 {
		// Without it the edited dump cannot delimit its body, and match-replace
		// keeps it in step with the edited body.
		req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
		err := proxify.MatchReplaceRequest(req, r.matchReplace)
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

// replayJSONL resends the requests in proxify JSONL output that pass rules, in
// order, and writes one status line per request to out. A request that fails
// to send is reported and skipped, as is one the filter cannot evaluate; a line
// that is not valid JSON, or a match-replace rule that fails, stops the replay.
func replayJSONL(in io.Reader, client *http.Client, out io.Writer, rules requestRules) error {
	if err := rules.validate(); err != nil {
		return err
	}
	r := bufio.NewReader(in)
	for lineNo := 1; ; lineNo++ {
		line, readErr := r.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		if line = bytes.TrimSpace(line); len(line) > 0 {
			var record types.HTTPRequestResponseLog
			if err := json.Unmarshal(line, &record); err != nil {
				return fmt.Errorf("line %d: %w", lineNo, err)
			}
			if record.Request != nil && record.Request.Raw != "" {
				status, err := replayOne(client, record, rules)
				if err != nil {
					return fmt.Errorf("line %d: %w", lineNo, err)
				}
				if status != "" {
					_, _ = fmt.Fprintln(out, status)
				}
			}
		}
		if readErr != nil {
			return nil
		}
	}
}

// replayOne returns the status line for record, or "" when rules skip it.
func replayOne(client *http.Client, record types.HTTPRequestResponseLog, rules requestRules) (string, error) {
	req, err := recordToRequest(record)
	if err != nil {
		return fmt.Sprintf("[error] %s: %s", record.URL, err), nil
	}
	if send, err := rules.apply(req); !send {
		return "", err
	}
	target := req.URL.String()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Sprintf("[error] %s %s: %s", req.Method, target, err), nil
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return fmt.Sprintf("[%d] %s %s", resp.StatusCode, req.Method, target), nil
}

// recordToRequest rebuilds a client request from the raw dump, which carries
// an origin-form request line, and the absolute URL logged next to it.
func recordToRequest(record types.HTTPRequestResponseLog) (*http.Request, error) {
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(record.Request.Raw)))
	if err != nil {
		return nil, err
	}
	// The logged body may be truncated by -max-size, so send what was kept.
	body, err := io.ReadAll(req.Body)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	// Without Content-Length the raw dump cannot delimit its body.
	if len(body) == 0 {
		body = []byte(record.Request.Body)
	}
	target, err := url.Parse(record.URL)
	if err != nil {
		return nil, err
	}
	req.URL = target
	req.RequestURI = ""
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.TransferEncoding = nil
	return req, nil
}
