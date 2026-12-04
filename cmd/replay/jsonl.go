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
	"strings"

	"github.com/projectdiscovery/proxify/pkg/types"
)

func runJSONL(path, proxy string) error {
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
	return replayJSONL(f, client, os.Stdout)
}

// replayJSONL resends every request in proxify JSONL output, in order, and
// writes one status line per request to out. A request that fails to send is
// reported and skipped; a line that is not valid JSON stops the replay.
func replayJSONL(in io.Reader, client *http.Client, out io.Writer) error {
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
				_, _ = fmt.Fprintln(out, replayOne(client, record))
			}
		}
		if readErr != nil {
			return nil
		}
	}
}

func replayOne(client *http.Client, record types.HTTPRequestResponseLog) string {
	req, err := recordToRequest(record)
	if err != nil {
		return fmt.Sprintf("[error] %s: %s", record.URL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Sprintf("[error] %s %s: %s", req.Method, record.URL, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return fmt.Sprintf("[%d] %s %s", resp.StatusCode, req.Method, record.URL)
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
