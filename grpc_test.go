package proxify

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/grpcstream"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	yamlv3 "gopkg.in/yaml.v3"
)

func grpcFrame(payload string) []byte {
	b := make([]byte, 5, 5+len(payload))
	binary.BigEndian.PutUint32(b[1:], uint32(len(payload)))
	return append(b, payload...)
}

func TestGRPCMessagesAreLogged(t *testing.T) {
	// Answers every request message with one reply, the way a gRPC server does.
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		body, _ := io.ReadAll(r.Body)
		for len(body) >= 5 {
			n := int(binary.BigEndian.Uint32(body[1:5]))
			_, _ = w.Write(grpcFrame("re: " + string(body[5:5+n])))
			body = body[5+n:]
		}
		w.Header().Set("Grpc-Status", "0")
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	out := filepath.Join(t.TempDir(), "logs.jsonl")
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Verbosity:       types.VerbositySilent,
		OutputDirectory: t.TempDir(),
		OutputFile:      out,
		OutputFormat:    "jsonl",
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	stop := stopProxyOnCleanup(t, p)
	go func() { _ = p.Run() }()
	waitListening(t, addr)

	ca, err := certs.GetRawCA()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.Bytes())
	tr := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()

	large := strings.Repeat("a", 4000)
	reqBody := append(grpcFrame("one"), grpcFrame("two")...)
	reqBody = append(reqBody, grpcFrame(large)...)
	target := upstream.URL + "/test.Echo/Say"
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("grpc-status trailer = %q", res.Trailer.Get("Grpc-Status"))
	}
	tr.CloseIdleConnections()
	time.Sleep(200 * time.Millisecond)
	stop()

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var record types.HTTPRequestResponseLog
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		if m := record.GRPC; m != nil {
			payload, err := base64.StdEncoding.DecodeString(m.Payload)
			if err != nil {
				t.Fatalf("invalid base64 payload: %v", err)
			}
			if record.URL != target || m.Length != int64(len(payload)) || m.Truncated {
				t.Fatalf("unexpected record: %s", line)
			}
			got = append(got, m.Direction+" "+string(payload))
		}
	}
	want := []string{"client one", "client two", "client " + large, "server re: one", "server re: two", "server re: " + large}
	if len(got) != len(want) {
		t.Fatalf("logged messages %q, want %q\n%s", got, want, data)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("logged messages %q, want %q", got, want)
		}
	}
}

func TestDecodeGRPC(t *testing.T) {
	// Field 1, length-delimited, "hi".
	msg := []byte{0x0a, 0x02, 'h', 'i'}
	if got := decodeGRPC(grpcstream.Message{Payload: msg}); got["1"] != "hi" {
		t.Fatalf("decoded %v, want field 1 = hi", got)
	}
	if got := decodeGRPC(grpcstream.Message{Payload: msg, Compressed: true}); got != nil {
		t.Fatalf("decoded a compressed payload: %v", got)
	}
	if got := decodeGRPC(grpcstream.Message{Payload: []byte("not protobuf")}); got != nil {
		t.Fatalf("decoded %v from text", got)
	}
}

func TestDecodeGRPCYAMLRecord(t *testing.T) {
	values := []string{"- item", "a'b: c", "null", "line1\nline2", "<<", "a\u2028b", "a\u2029b", "a\nb\tc", "\nlead", "trail\n"}
	var payload []byte
	for i, value := range values {
		payload = append(payload, byte((i+1)<<3|2), byte(len(value)))
		payload = append(payload, value...)
	}
	decoded := decodeGRPC(grpcstream.Message{Payload: payload})
	out := filepath.Join(t.TempDir(), "log.yaml")
	l := logger.NewLogger(&logger.OptionsLogger{
		Verbosity:    types.VerbositySilent,
		OutputFolder: t.TempDir(),
		OutputFile:   out,
		OutputFormat: "yaml",
		Elastic:      &elastic.Options{},
		Kafka:        &kafka.Options{},
	})
	l.LogGRPCMessage("https://example.com/test.Echo/Say", types.UserData{}, types.GRPCMessage{
		Direction: "client",
		Length:    int64(len(payload)),
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Decoded:   decoded,
	})
	l.Close()

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := yamlv3.Unmarshal(data, &record); err != nil {
		t.Fatalf("invalid yaml: %v\n%s", err, data)
	}
	grpc, _ := record["grpc"].(map[string]any)
	fields, _ := grpc["decoded"].(map[string]any)
	for i, want := range values {
		key := strconv.Itoa(i + 1)
		if got, ok := fields[key].(string); !ok || got != want {
			t.Fatalf("decoded field %s = %#v, want string %q\n%s", key, fields[key], want, data)
		}
	}
}

func TestTapGRPCLogsDecodedFields(t *testing.T) {
	out := filepath.Join(t.TempDir(), "log.jsonl")
	l := logger.NewLogger(&logger.OptionsLogger{
		Verbosity:    types.VerbositySilent,
		OutputFolder: t.TempDir(),
		OutputFile:   out,
		OutputFormat: "jsonl",
		Elastic:      &elastic.Options{},
		Kafka:        &kafka.Options{},
	})
	p := &Proxy{logger: l}
	body := io.NopCloser(bytes.NewReader(grpcFrame("\x0a\x02hi")))
	header := http.Header{"Content-Type": []string{"application/grpc"}}
	tap := p.tapGRPC(body, header, "https://example.com/test.Echo/Say", "client", types.UserData{})
	if _, err := io.ReadAll(tap); err != nil {
		t.Fatal(err)
	}
	l.Close()

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var record types.HTTPRequestResponseLog
	if err := json.Unmarshal(bytes.TrimSpace(data), &record); err != nil {
		t.Fatalf("%v: %s", err, data)
	}
	if record.GRPC == nil || record.GRPC.Decoded["1"] != "hi" {
		t.Fatalf("record %#v does not carry decoded field 1 = hi", record.GRPC)
	}
}

func TestTapGRPCSkipsFilteredMessages(t *testing.T) {
	match := false
	p := &Proxy{}
	body := io.NopCloser(bytes.NewReader(grpcFrame("\x0a\x02hi")))
	header := http.Header{"Content-Type": []string{"application/grpc"}}
	tap := p.tapGRPC(body, header, "https://example.com/test.Echo/Say", "client", types.UserData{Match: &match})
	if _, err := io.ReadAll(tap); err != nil {
		t.Fatal(err)
	}
}
