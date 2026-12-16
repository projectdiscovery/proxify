package proxify

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"

	"github.com/projectdiscovery/proxify/pkg/grpcstream"
	"github.com/projectdiscovery/proxify/pkg/protoraw"
	"github.com/projectdiscovery/proxify/pkg/types"
)

// grpcTap decodes the messages of a gRPC body as it is forwarded.
type grpcTap struct {
	io.ReadCloser
	stream *grpcstream.Stream
}

func (t *grpcTap) Read(b []byte) (int, error) {
	n, err := t.ReadCloser.Read(b)
	t.stream.Feed(b[:n])
	return n, err
}

func isGRPC(h http.Header) bool {
	ct := strings.ToLower(strings.TrimSpace(h.Get("Content-Type")))
	return ct == "application/grpc" || strings.HasPrefix(ct, "application/grpc+") || strings.HasPrefix(ct, "application/grpc;")
}

// tapGRPC logs each message of body, sent in the given direction of a gRPC
// call, while it is forwarded.
func (p *Proxy) tapGRPC(body io.ReadCloser, h http.Header, url, direction string, userData types.UserData) io.ReadCloser {
	if body == nil || body == http.NoBody || !isGRPC(h) {
		return body
	}
	stream := grpcstream.NewStream(strings.ToLower(strings.TrimSpace(h.Get("Grpc-Encoding"))), func(m grpcstream.Message) {
		if userData.Match != nil && !*userData.Match {
			return
		}
		p.logger.LogGRPCMessage(url, userData, types.GRPCMessage{
			Direction:  direction,
			Length:     m.Length,
			Compressed: m.Compressed,
			Truncated:  m.Truncated,
			Payload:    base64.StdEncoding.EncodeToString(m.Payload),
			Decoded:    decodeGRPC(m),
		})
	})
	return &grpcTap{ReadCloser: body, stream: stream}
}

func decodeGRPC(m grpcstream.Message) map[string]any {
	if m.Compressed || len(m.Payload) == 0 {
		return nil
	}
	fields, _ := protoraw.Decode(m.Payload)
	return fields
}
