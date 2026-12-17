package types

import (
	"io"
	"net/http"
	"net/http/httputil"
	"strings"

	pdhttpUtils "github.com/projectdiscovery/utils/http"
	yamlv3 "gopkg.in/yaml.v3"
)

// UserData is context used to identify a http
// transaction and its state like match, response etc.
type UserData struct {
	ID          string
	Match       *bool
	HasResponse bool
	Host        string
}

// HTTPTransaction is a struct for http transaction
// it contains data of every request/response obtained
// from proxy
type HTTPTransaction struct {
	Userdata   UserData
	RawData    []byte
	Data       []byte
	DataString string
	Name       string
	PartSuffix string
	Format     string

	Request  *http.Request
	Response *http.Response
}

// HTTPRequestResponseLog is a struct for http request and response log
// it is a processed version of http transaction for logging
// in more structured format than just raw bytes
type HTTPRequestResponseLog struct {
	Timestamp string            `json:"timestamp,omitempty"`
	URL       string            `json:"url,omitempty"`
	Request   *HTTPRequest      `json:"request,omitempty"`
	Response  *HTTPResponse     `json:"response,omitempty"`
	WebSocket *WebSocketMessage `json:"websocket,omitempty"`
	GRPC      *GRPCMessage      `json:"grpc,omitempty"`
}

// WebSocketMessage is one message relayed over an upgraded connection.
type WebSocketMessage struct {
	// Direction is "client" for messages sent to the server, "server" otherwise.
	Direction string `json:"direction"`
	Type      string `json:"type"`
	// Length is the full payload size; Payload may be truncated.
	Length int `json:"length"`
	// Payload holds text as is and other types base64 encoded.
	Payload string `json:"payload,omitempty"`
}

// GRPCMessage is one message of a gRPC call.
type GRPCMessage struct {
	// Direction is "client" for messages sent to the server, "server" otherwise.
	Direction string `json:"direction"`
	// Length is the full payload size; Payload may be truncated.
	Length int64 `json:"length"`
	// Compressed is set when the payload could not be decompressed.
	Compressed bool `json:"compressed,omitempty"`
	// Truncated is set when the message was too large to decode.
	Truncated bool `json:"truncated,omitempty"`
	// Payload is the base64 encoded message.
	Payload string `json:"payload,omitempty"`
	// Decoded holds the fields of Payload keyed by field number, read without
	// the schema.
	Decoded DecodedFields `json:"decoded,omitempty"`
}

// DecodedFields holds the fields decoded from a gRPC message payload.
type DecodedFields map[string]any

// MarshalYAML encodes the fields with yaml.v3 so decoded strings stay valid
// and keep their string type.
func (d DecodedFields) MarshalYAML() ([]byte, error) {
	var node yamlv3.Node
	if err := node.Encode(map[string]any(d)); err != nil {
		return nil, err
	}
	quoteYAMLStrings(&node)
	return yamlv3.Marshal(&node)
}

func quoteYAMLStrings(node *yamlv3.Node) {
	if node.Kind == yamlv3.ScalarNode && node.Tag == "!!str" {
		node.Style = yamlv3.DoubleQuotedStyle
	}
	for _, child := range node.Content {
		quoteYAMLStrings(child)
	}
}

// HTTPRequest is a struct for http request
type HTTPRequest struct {
	Header map[string]string `json:"header,omitempty"`
	Body   string            `json:"body,omitempty"`
	Raw    string            `json:"raw,omitempty"`
}

// NewHttpRequestData creates a new HttpRequest with data extracted from an http.Request
func NewHttpRequestData(req *http.Request) (*HTTPRequest, error) {
	httpRequest := &HTTPRequest{
		Header: make(map[string]string),
	}

	// Extract headers from the request
	httpRequest.Header["scheme"] = req.URL.Scheme
	httpRequest.Header["method"] = req.Method
	httpRequest.Header["path"] = req.URL.Path
	httpRequest.Header["host"] = req.URL.Host
	for key, values := range req.Header {
		httpRequest.Header[key] = strings.Join(values, ", ")
	}

	// Extract body from the request
	reqBody, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = req.Body.Close()
	}()
	req.Body = io.NopCloser(strings.NewReader(string(reqBody)))
	httpRequest.Body = string(reqBody)

	// Extract raw request
	reqdumpNoBody, err := httputil.DumpRequest(req, true)
	if err != nil {
		return nil, err
	}
	httpRequest.Raw = string(reqdumpNoBody)

	return httpRequest, nil
}

// HTTPResponse is a struct for http response
type HTTPResponse struct {
	Header map[string]string `json:"header,omitempty"`
	Body   string            `json:"body,omitempty"`
	Raw    string            `json:"raw,omitempty"`
}

// NewHttpResponseData creates a new HttpResponse with data extracted from an http.Response
func NewHttpResponseData(resp *pdhttpUtils.ResponseChain) (*HTTPResponse, error) {
	httpResponse := &HTTPResponse{
		Header: make(map[string]string),
	}
	// Extract headers from the response
	for key, values := range resp.Response().Header {
		httpResponse.Header[key] = strings.Join(values, ", ")
	}
	httpResponse.Body = resp.Body().String()
	httpResponse.Raw = resp.Headers().String() // doesn't include body

	return httpResponse, nil
}
