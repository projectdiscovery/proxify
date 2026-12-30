package logger

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/file"
	"github.com/projectdiscovery/proxify/pkg/logger/har"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/utils/conversion"
	pdhttpUtils "github.com/projectdiscovery/utils/http"
	stringsutil "github.com/projectdiscovery/utils/strings"

	"github.com/projectdiscovery/proxify/pkg/types"
)

const (
	dataWithNewLine       = "%s\n"
	dataWithoutNewLine    = "%s"
	LoggerConfigFilename  = "export-config.yaml"
	maxLoggedRequestBody  = 4096
	maxLoggedResponseBody = 4096
)

type OptionsLogger struct {
	Verbosity    types.Verbosity
	OutputFolder string // when output is written to multiple files
	OutputFile   string // when output is written to single file
	OutputFormat string // jsonl or yaml
	OutputHar    string // when output is written to a HAR file
	DumpRequest  bool   // dump request to file
	DumpResponse bool   // dump response to file
	MaxSize      int    // max size of the output
	Dedupe       bool   // skip requests already logged
	Elastic      *elastic.Options
	Kafka        *kafka.Options
}

type Store interface {
	Save(data types.HTTPTransaction) error
}

type Logger struct {
	options    *OptionsLogger
	asyncqueue chan logTransaction
	Store      []Store
	sWriter    OutputFileWriter // sWriter is the structured writer
	harLogger  *har.Logger
	dedupe     *dedupe
	writeDone  chan struct{}
	pending    sync.WaitGroup
	stop       chan struct{}
	pendingMu  sync.Mutex
	pendingReq map[*bodyCapture]*requestState

	// In-flight connections and streams may log after Close.
	closeMu sync.RWMutex
	closed  bool
}

// NewLogger instance
func NewLogger(options *OptionsLogger) *Logger {
	logger := &Logger{
		options:    options,
		asyncqueue: make(chan logTransaction, 1000),
		stop:       make(chan struct{}),
	}
	if options.Elastic != nil && options.Elastic.Addr != "" {
		store, err := elastic.New(options.Elastic)
		if err != nil {
			gologger.Warning().Msgf("Error while creating elastic logger: %s", err)
		} else {
			logger.Store = append(logger.Store, store)
		}
	}
	if options.Kafka != nil && options.Kafka.Addr != "" {
		kfoptions := kafka.Options{
			Addr:  options.Kafka.Addr,
			Topic: options.Kafka.Topic,
		}
		store, err := kafka.New(&kfoptions)
		if err != nil {
			gologger.Warning().Msgf("Error while creating kafka logger: %s", err)
		} else {
			logger.Store = append(logger.Store, store)

		}
	}
	store, err := file.New(&file.Options{
		OutputFolder: options.OutputFolder,
	})
	if err != nil {
		gologger.Warning().Msgf("Error while creating file logger: %s", err)
	} else {
		logger.Store = append(logger.Store, store)
	}

	// setup structured writer
	if options.OutputFormat != "" {
		sWriter, err := NewOutputFileWriter(options.OutputFormat, options.OutputFile)
		if err != nil {
			gologger.Warning().Msgf("Error while creating structured writer: %s", err)
		} else {
			logger.sWriter = sWriter
		}
	}

	if options.OutputHar != "" {
		harLogger, err := har.NewLogger(options.OutputHar, har.FlushInterval)
		if err != nil {
			gologger.Error().Msgf("Could not create HAR logger: %s", err)
		} else {
			logger.harLogger = harLogger
		}
	}

	if options.Dedupe {
		logger.dedupe = newDedupe()
	}

	logger.writeDone = make(chan struct{})
	go func() {
		defer close(logger.writeDone)
		logger.AsyncWrite()
	}()
	return logger
}

// logTransaction contains metadata snapshots and bodies captured by forwarding.
type logTransaction struct {
	types.HTTPTransaction
	requestBody, responseBody *bodyCapture
	martianID                 string
	message                   *types.HTTPRequestResponseLog
}

type requestBodyKey struct{}

type requestState struct {
	body        *bodyCapture
	transaction logTransaction
	once        sync.Once
	mu          sync.Mutex
	queued      bool
	responses   []logTransaction
}

func requestMartianID(req *http.Request) string {
	if req == nil {
		return ""
	}
	ctx := martian.NewContext(req)
	if ctx == nil {
		return ""
	}
	return ctx.ID()
}

func (l *Logger) startPending() bool {
	l.closeMu.RLock()
	defer l.closeMu.RUnlock()
	if l.closed {
		return false
	}
	l.pending.Add(1)
	return true
}

func (l *Logger) flushRequest(state *requestState) {
	state.once.Do(func() {
		l.asyncqueue <- state.transaction
		state.mu.Lock()
		for _, response := range state.responses {
			l.asyncqueue <- response
		}
		state.responses = nil
		state.queued = true
		close(state.body.queued)
		state.mu.Unlock()

		l.pendingMu.Lock()
		if l.pendingReq[state.body] == state {
			delete(l.pendingReq, state.body)
		}
		l.pendingMu.Unlock()
	})
}

func (l *Logger) queueRequestResponse(body *bodyCapture, transaction logTransaction) {
	if !l.startPending() {
		return
	}
	defer l.pending.Done()

	state := body.request
	if state == nil {
		l.asyncqueue <- transaction
		return
	}
	state.mu.Lock()
	if !state.queued {
		state.responses = append(state.responses, transaction)
		state.mu.Unlock()
		return
	}
	state.mu.Unlock()
	l.asyncqueue <- transaction
}

// LogRequest and user data
func (l *Logger) LogRequest(req *http.Request, userdata types.UserData) error {
	if req == nil {
		return nil
	}

	body := captureBodyHash(req.Body, req.Trailer, maxLoggedRequestBody, l.dedupe != nil)
	if req.Body != nil && req.Body != http.NoBody {
		req.Body = body
	}

	*req = *req.WithContext(context.WithValue(req.Context(), requestBodyKey{}, body))
	loggedReq := req.Clone(req.Context())
	loggedReq.Body = http.NoBody
	transaction := logTransaction{
		HTTPTransaction: types.HTTPTransaction{Userdata: userdata, Request: loggedReq},
		requestBody:     body,
		martianID:       requestMartianID(req),
	}
	if l.dedupe == nil {
		l.enqueue(transaction)
		return nil
	}
	body.queued = make(chan struct{})
	l.closeMu.RLock()
	if l.closed {
		l.closeMu.RUnlock()
		close(body.queued)
		return nil
	}
	state := &requestState{body: body, transaction: transaction}
	body.request = state
	l.pendingMu.Lock()
	if l.pendingReq == nil {
		l.pendingReq = make(map[*bodyCapture]*requestState)
	}
	l.pendingReq[body] = state
	l.pendingMu.Unlock()
	l.closeMu.RUnlock()
	body.setHashDone(func() { l.flushRequest(state) })

	return nil
}

// LogWebSocketMessage records one message relayed on the upgraded connection
// that started with the request to url.
func (l *Logger) LogWebSocketMessage(url string, userdata types.UserData, msg types.WebSocketMessage) {
	msg.Payload = truncate(msg.Payload)
	l.logMessage(userdata, &types.HTTPRequestResponseLog{URL: url, WebSocket: &msg})
}

// LogGRPCMessage records one message of the gRPC call to url.
func (l *Logger) LogGRPCMessage(url string, userdata types.UserData, msg types.GRPCMessage) {
	l.logMessage(userdata, &types.HTTPRequestResponseLog{URL: url, GRPC: &msg})
}

func truncate(payload string) string {
	if len(payload) > maxLoggedResponseBody {
		return payload[:maxLoggedResponseBody]
	}
	return payload
}

// logMessage writes a record for one message of a stream that outlives its
// request.
func (l *Logger) logMessage(userdata types.UserData, record *types.HTTPRequestResponseLog) {
	if userdata.Match != nil && !*userdata.Match {
		return
	}
	record.Timestamp = time.Now().Format(time.RFC3339)
	l.enqueue(logTransaction{message: record})
}

// enqueue drops transactions that arrive after Close: the proxy keeps serving
// in-flight connections, and the queue is closed by then.
func (l *Logger) enqueue(t logTransaction) {
	l.closeMu.RLock()
	defer l.closeMu.RUnlock()
	if !l.closed {
		l.asyncqueue <- t
	}
}

// LogResponse and user data
func (l *Logger) LogResponse(resp *http.Response, userdata types.UserData) error {
	if resp == nil {
		return nil
	}

	loggedResp := new(http.Response)
	*loggedResp = *resp
	loggedResp.Header = resp.Header.Clone()
	loggedResp.Trailer = resp.Trailer.Clone()
	loggedResp.Body = http.NoBody

	var requestBody, responseBody *bodyCapture
	var martianID string

	if resp.Request != nil {
		// An early response can arrive while the upload is still filling trailers.
		// The worker uses the capture's final trailer copy instead.
		martianID = requestMartianID(resp.Request)
		requestBody, _ = resp.Request.Context().Value(requestBodyKey{}).(*bodyCapture)
		request := *resp.Request
		request.Trailer = nil
		// An uncaptured proxy request still has a live body owned by the transport.
		// Only direct logger calls keep that body for the worker to read.
		if requestBody != nil || martianID != "" || request.Body == nil {
			request.Body = http.NoBody
		}
		loggedResp.Request = request.Clone(request.Context())
	}

	// An upgraded body is a live connection, not an HTTP message body.
	if resp.StatusCode != http.StatusSwitchingProtocols {
		responseBody = captureBody(resp.Body, resp.Trailer, maxLoggedResponseBody)
		if resp.Body != nil && resp.Body != http.NoBody {
			resp.Body = responseBody
		}
	}

	transaction := logTransaction{
		HTTPTransaction: types.HTTPTransaction{Userdata: userdata, Response: loggedResp, Request: loggedResp.Request},
		requestBody:     requestBody,
		responseBody:    responseBody,
		martianID:       martianID,
	}
	if l.dedupe == nil || requestBody == nil || requestBody.queued == nil {
		l.enqueue(transaction)
		return nil
	}
	l.queueRequestResponse(requestBody, transaction)

	return nil
}

func (l *Logger) writeHAR(transaction logTransaction, httpData types.HTTPTransaction) {
	if l.harLogger == nil || transaction.martianID == "" {
		return
	}

	// Request logs own the HAR request entry so a later response cannot duplicate the ID.
	if httpData.Response == nil {
		if httpData.Request == nil {
			return
		}
		if err := l.harLogger.RecordRequest(transaction.martianID, httpData.Request); err != nil {
			gologger.Error().Msgf("Could not modify HAR request: %s\n", err)
		}
		return
	}

	if err := l.harLogger.RecordResponse(transaction.martianID, httpData.Response); err != nil {
		gologger.Error().Msgf("Could not modify HAR response: %s\n", err)
	}
}

// AsyncWrite data
func (l *Logger) AsyncWrite() {
	for transaction := range l.asyncqueue {
		if transaction.message != nil {
			if l.sWriter != nil {
				if err := l.sWriter.Write(transaction.message); err != nil {
					gologger.Warning().Msgf("Error while logging: %s", err)
				}
			}
			continue
		}
		httpData := transaction.HTTPTransaction
		if httpData.Request == nil || httpData.Request.URL == nil {
			// we can't do anything without a valid request; a queued
			// request without a URL would panic in DumpRequest
			continue
		}
		if transaction.requestBody != nil {
			body, trailer, err := transaction.requestBody.snapshot()
			if err != nil {
				gologger.Warning().Msgf("Error capturing request body: %s", err)
			}
			if httpData.Request != nil {
				httpData.Request.Body = body
				httpData.Request.Trailer = trailer
			}
		}

		if transaction.responseBody != nil {
			body, trailer, err := transaction.responseBody.snapshot()
			if err != nil {
				gologger.Warning().Msgf("Error capturing response body: %s", err)
			}
			if httpData.Response != nil {
				httpData.Response.Body = body
				httpData.Response.Trailer = trailer
			}
		}

		var dupResponse bool
		if l.dedupe != nil {
			if httpData.Response == nil {
				if l.dedupe.skipRequest(transaction.martianID, httpData.Request) {
					continue
				}
			} else {
				dupResponse = l.dedupe.skipResponse(transaction.martianID)
			}
		}

		if !dupResponse {
			l.writeHAR(transaction, httpData)
		}

		// we have better options to handle this
		// i.e Buffer reuse and normalizing request/response body (removing encoding etc)
		reqDump, err := httputil.DumpRequest(httpData.Request, true)
		if err != nil {
			gologger.Warning().Msgf("Error while dumping request: %s", err)
		}

		// debug log request if true
		if !dupResponse {
			l.debugLogRequest(reqDump, httpData.Request)
		}

		var respChain *pdhttpUtils.ResponseChain
		if httpData.Response != nil {
			respChainx := pdhttpUtils.NewResponseChain(httpData.Response, maxLoggedResponseBody)
			if err := respChainx.Fill(); err == nil {
				respChain = respChainx
			} else {
				gologger.Warning().Msgf("responseChain: Error while dumping response: %s", err)
			}
		}

		// debug log response if true
		if respChain != nil && !dupResponse {
			if err := l.debugLogResponse(respChain); err != nil {
				gologger.Warning().Msgf("Error while logging response: %s", err)
			}
		}

		// first write to structured writer
		if l.sWriter != nil {
			filtered := httpData.Userdata.Match != nil && !*httpData.Userdata.Match
			if httpData.Response != nil {
				if l.dedupe == nil {
					if !filtered {
						if record := buildStructuredRecord(httpData, respChain); record != nil {
							l.writeStructuredRecord(record)
						}
					}
				} else {
					records := l.dedupe.writerResponse(httpData.Request, dupResponse, filtered, func() *types.HTTPRequestResponseLog {
						return buildStructuredRecord(httpData, respChain)
					})
					for _, record := range records {
						l.writeStructuredRecord(record)
					}
				}
			}
		}

		// write to other writers
		if !dupResponse && len(l.Store) > 0 {
			outputData := httpData
			// A request that was logged is queued on its own before its response,
			// so writing it again here would store it twice. With a request
			// callback only the response is logged, and brings the request.
			if httpData.Response == nil || transaction.requestBody == nil {
				outputData.Data = reqDump
				outputData.RawData = reqDump
				outputData.Userdata.HasResponse = false
				l.storeWriter(outputData)
			}

			// write response if available
			if respChain != nil {
				respBytes := respChain.FullResponse().Bytes()
				outputData.Data = respBytes
				outputData.RawData = respBytes
				outputData.Userdata.HasResponse = true
				l.storeWriter(outputData)
			}
		}
	}
	if l.dedupe != nil && l.sWriter != nil {
		for _, record := range l.dedupe.flushWriter() {
			l.writeStructuredRecord(record)
		}
	}
}

func buildStructuredRecord(httpData types.HTTPTransaction, respChain *pdhttpUtils.ResponseChain) *types.HTTPRequestResponseLog {
	sData := &types.HTTPRequestResponseLog{
		Timestamp: time.Now().Format(time.RFC3339),
		URL:       httpData.Request.URL.String(),
	}
	sRequest, err := types.NewHttpRequestData(httpData.Request)
	if err != nil {
		gologger.Warning().Msgf("Error while creating request: %s", err)
		return nil
	}
	sData.Request = sRequest
	if respChain != nil {
		sResponse, err := types.NewHttpResponseData(respChain)
		if err != nil {
			gologger.Warning().Msgf("Error while creating response: %s", err)
		}
		sData.Response = sResponse
	}
	if sData.Response == nil {
		return nil
	}
	return sData
}

func (l *Logger) writeStructuredRecord(record *types.HTTPRequestResponseLog) {
	// write to structured writer with whatever data we have
	if err := l.sWriter.Write(record); err != nil {
		gologger.Warning().Msgf("Error while logging: %s", err)
	}
}

// Close logger instance
func (l *Logger) Close() {
	l.closeMu.Lock()
	l.closed = true
	l.closeMu.Unlock()
	if l.stop != nil {
		close(l.stop)
	}
	l.pending.Wait()
	l.pendingMu.Lock()
	states := make([]*requestState, 0, len(l.pendingReq))
	for _, state := range l.pendingReq {
		states = append(states, state)
	}
	l.pendingMu.Unlock()
	for _, state := range states {
		state.body.stop()
		l.flushRequest(state)
	}
	l.pending.Wait()
	close(l.asyncqueue)
	if l.writeDone != nil {
		<-l.writeDone
	}

	if l.harLogger != nil {
		if err := l.harLogger.Close(); err != nil {
			gologger.Error().Msgf("Could not close HAR logger: %s\n", err)
		}
	}

	if l.sWriter != nil {
		if err := l.sWriter.Close(); err != nil {
			gologger.Error().Msgf("Could not close OutputFileWriter: %s", err)
		}
	}
}

// debugLogRequest logs the request to the console if debugging is enabled
func (l *Logger) debugLogRequest(reqdump []byte, req *http.Request) {
	if l.options == nil || l.options.Verbosity < types.VerbosityVeryVerbose {
		return
	}

	contentType := req.Header.Get("Content-Type")
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(b))

		if isASCIICheckRequired(contentType) && !govalidator.IsPrintableASCII(string(b)) {
			reqdump, _ = httputil.DumpRequest(req, false)
		}
	}

	gologger.Silent().Msgf("%s", string(reqdump))
}

// debugLogResponse logs the response to the console if debugging is enabled
func (l *Logger) debugLogResponse(respChain *pdhttpUtils.ResponseChain) error {
	if l.options == nil || l.options.Verbosity < types.VerbosityVeryVerbose {
		return nil
	}

	contentType := respChain.Response().Header.Get("Content-Type")
	if isASCIICheckRequired(contentType) && !govalidator.IsPrintableASCII(conversion.String(respChain.Body().Bytes())) {
		gologger.Silent().Msgf("%s", respChain.Headers().String())
	} else {
		gologger.Silent().Msgf("%s", respChain.FullResponse().String())
	}

	return nil
}

// storeWriter writes the data to the store (file, kafka, elastic)
// this can be refactored to make it more readable and scalable
// with improved interface and probably use of structure http data
// instead of raw bytes
func (l *Logger) storeWriter(outputdata types.HTTPTransaction) {
	if !l.options.DumpRequest && !l.options.DumpResponse {
		outputdata.PartSuffix = ""
	} else if l.options.DumpRequest && !outputdata.Userdata.HasResponse {
		outputdata.PartSuffix = ".request"
	} else if l.options.DumpResponse && outputdata.Userdata.HasResponse {
		outputdata.PartSuffix = ".response"
	} else {
		return
	}

	outputdata.Name = fmt.Sprintf("%s%s-%s", safeFileName(outputdata.Userdata.Host), outputdata.PartSuffix, outputdata.Userdata.ID)
	if outputdata.Userdata.HasResponse && (!l.options.DumpRequest && !l.options.DumpResponse) {
		if outputdata.Userdata.Match != nil && *outputdata.Userdata.Match {
			outputdata.Name = outputdata.Name + ".match"
		}
	}

	outputdata.Format = dataWithoutNewLine
	if !strings.HasSuffix(string(outputdata.Data), "\n") {
		outputdata.Format = dataWithNewLine
	}

	outputdata.DataString = fmt.Sprintf(outputdata.Format, outputdata.Data)
	if outputdata.Userdata.HasResponse {
		outputdata.Format = "\n" + outputdata.Format
	}
	outputdata.RawData = []byte(fmt.Sprintf(outputdata.Format, outputdata.RawData))

	if l.options.MaxSize > 0 {
		outputdata.DataString = stringsutil.Truncate(outputdata.DataString, l.options.MaxSize)
		outputdata.RawData = []byte(stringsutil.Truncate(string(outputdata.RawData), l.options.MaxSize))
	}

	for _, store := range l.Store {
		err := store.Save(outputdata)
		if err != nil {
			gologger.Warning().Msgf("Error while logging: %s", err)
		}
	}
}

// safeFileName makes a Host header value safe to use in a file name. The
// value comes from the client, so every byte outside [A-Za-z0-9._-]
// (path separators included) becomes '_'. That includes the port's ':',
// which on Windows names an alternate data stream instead of the file.
func safeFileName(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		default:
			return '_'
		}
	}, host)
}

func isASCIICheckRequired(contentType string) bool {
	return stringsutil.ContainsAny(contentType, "application/octet-stream", "application/x-www-form-urlencoded")
}
