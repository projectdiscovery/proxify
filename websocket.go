package proxify

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"

	"github.com/projectdiscovery/proxify/pkg/types"
	"github.com/projectdiscovery/proxify/pkg/websocket"
)

// webSocketTap decodes the messages of an upgraded connection while martian
// relays it: client bytes are written to the body and server bytes are read
// from it.
type webSocketTap struct {
	io.ReadWriteCloser
	fromClient, fromServer *websocket.Stream
}

func (t *webSocketTap) Read(b []byte) (int, error) {
	n, err := t.ReadWriteCloser.Read(b)
	t.fromServer.Feed(b[:n])
	return n, err
}

func (t *webSocketTap) Write(b []byte) (int, error) {
	n, err := t.ReadWriteCloser.Write(b)
	t.fromClient.Feed(b[:n])
	return n, err
}

// tapWebSocket logs the messages of a WebSocket upgrade response. Other
// upgrades are left alone since their framing is unknown.
func (p *Proxy) tapWebSocket(resp *http.Response, userData types.UserData) {
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return
	}
	body, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return
	}
	url := resp.Request.URL.String()
	logAs := func(direction string) func(websocket.Message) {
		return func(m websocket.Message) {
			payload := string(m.Payload)
			if m.Opcode != websocket.OpText {
				payload = base64.StdEncoding.EncodeToString(m.Payload)
			}
			p.logger.LogWebSocketMessage(url, userData, types.WebSocketMessage{
				Direction: direction,
				Type:      m.Opcode.String(),
				Length:    len(m.Payload),
				Payload:   payload,
			})
		}
	}
	client, server := websocket.NegotiatedDeflate(resp.Header)
	resp.Body = &webSocketTap{
		ReadWriteCloser: body,
		fromClient:      websocket.NewStream(client, logAs("client")),
		fromServer:      websocket.NewStream(server, logAs("server")),
	}
}
