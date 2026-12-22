package util

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"regexp"
	"sort"
	"strings"
)

// addHeaders stores every header in m under its lowercase, underscore form and
// returns them as one "name: value" line per header, in name order.
func addHeaders(m map[string]interface{}, header http.Header) string {
	keys := make([]string, 0, len(header))
	values := make(map[string]string, len(header))
	for k, v := range header {
		k = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(k, "-", "_")))
		vv := strings.Join(v, " ")
		if _, seen := values[k]; !seen {
			keys = append(keys, k)
		}
		values[k] = vv
		m[k] = vv
	}
	sort.Strings(keys)
	var lines strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&lines, "%s: %s\n", k, values[k])
	}
	return lines.String()
}

// HTTPRequestToMap Converts HTTP Request to Matcher Map
func HTTPRequestToMap(req *http.Request) (map[string]interface{}, error) {
	m := make(map[string]interface{})
	m["all_headers"] = addHeaders(m, req.Header)

	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if req.Body != http.NoBody {
			req.Body = io.NopCloser(bytes.NewBuffer(body))
		}
	}
	m["body"] = string(body)

	reqdump, err := httputil.DumpRequest(req, true)
	if err != nil {
		return nil, err
	}
	reqdumpString := string(reqdump)
	m["raw"] = reqdumpString
	m["request"] = reqdumpString
	m["method"] = req.Method
	m["path"] = req.URL.Path
	m["host"] = req.URL.Host
	m["scheme"] = req.URL.Scheme
	m["url"] = req.URL.String()
	m["query"] = req.URL.Query().Encode()

	return m, nil
}

// HTTPResponseToMap Converts HTTP Response to Matcher Map
func HTTPResponseToMap(resp *http.Response) (map[string]interface{}, error) {
	m := make(map[string]interface{})

	// Headers go in first so a header such as "Status-Code" sent by the peer
	// cannot replace the values proxify computes itself.
	m["all_headers"] = addHeaders(m, resp.Header)
	m["content_length"] = resp.ContentLength
	m["status_code"] = resp.StatusCode

	// a response handed to the DSL can have no body at all, which reads as an
	// empty one instead of failing the evaluation
	var body []byte
	if resp.Body != nil {
		var err error
		body, err = io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		_ = resp.Body.Close()
		if resp.Body != http.NoBody {
			resp.Body = io.NopCloser(bytes.NewBuffer(body))
		}
	}
	m["body"] = string(body)

	if r, err := httputil.DumpResponse(resp, true); err == nil {
		responseString := string(r)
		m["raw"] = responseString
		m["response"] = responseString
	}

	return m, nil
}

// MatchAnyRegex checks if data matches any pattern
func MatchAnyRegex(regexes []string, data string) bool {
	for _, regex := range regexes {
		if ok, err := regexp.MatchString(regex, data); err == nil && ok {
			return true
		}
	}
	return false
}

// EvalBoolSlice evaluates a slice of bools using a logical AND
func EvalBoolSlice(slice []bool) bool {
	if len(slice) == 0 {
		return false
	}
	result := slice[0]
	for _, b := range slice {
		result = result && b
	}
	return result
}
