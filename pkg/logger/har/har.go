package har

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/martian/v3/har"
)

const FlushInterval = 10 * time.Second

// entriesEnd closes the entries array, the log and the HAR object, exactly as
// the two-space indented json.Encoder used by append and rewriteFile does.
const entriesEnd = "\n    ]\n  }\n}\n"

type Writer struct {
	f     *os.File
	mutex *sync.Mutex
}

type Logger struct {
	martianHarLogger *har.Logger
	writer           *Writer
	done             chan struct{}
	wg               sync.WaitGroup
}

func NewLogger(filePath string, flushInterval time.Duration) (*Logger, error) {
	martianHarLogger := har.NewLogger()
	writer, err := newWriter(filePath)
	if err != nil {
		return nil, err
	}

	logger := &Logger{
		martianHarLogger: martianHarLogger,
		writer:           writer,
		done:             make(chan struct{}),
	}

	logger.wg.Add(1)
	go func(logger *Logger) {
		defer logger.wg.Done()
		ticker := time.NewTicker(flushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := writer.append(martianHarLogger.ExportAndReset()); err != nil {
					gologger.Error().Msgf("Could not write HAR log: %s\n", err)
				}
			case <-logger.done:
				return
			}
		}
	}(logger)

	return logger, nil
}

func newWriter(filePath string) (*Writer, error) {
	file, err := os.Create(filePath)
	if err != nil {
		return nil, err
	}
	return &Writer{f: file, mutex: &sync.Mutex{}}, nil
}

func (l *Logger) ModifyRequest(req *http.Request) error {
	return l.martianHarLogger.ModifyRequest(req)
}

func (l *Logger) ModifyResponse(resp *http.Response) error {
	return l.martianHarLogger.ModifyResponse(resp)
}

func (l *Logger) RecordRequest(id string, req *http.Request) error {
	return l.martianHarLogger.RecordRequest(id, req)
}

func (l *Logger) RecordResponse(id string, resp *http.Response) error {
	return l.martianHarLogger.RecordResponse(id, resp)
}

func (l *Logger) Flush() error {
	return l.writer.append(l.martianHarLogger.ExportAndReset())
}

func (w *Writer) append(harObj *har.HAR) error {
	if harObj == nil || harObj.Log == nil || len(harObj.Log.Entries) == 0 {
		return nil
	}

	w.mutex.Lock()
	defer w.mutex.Unlock()

	// Check if file is empty (new file)
	fileInfo, err := w.f.Stat()
	if err != nil {
		return err
	}

	if fileInfo.Size() == 0 {
		// Write complete HAR structure for new file
		encoder := json.NewEncoder(w.f)
		encoder.SetIndent("", "  ")
		return encoder.Encode(harObj)
	}

	// For existing file, append entries efficiently
	return w.appendEntries(harObj.Log.Entries)
}

func (w *Writer) appendEntries(entries []*har.Entry) error {
	// Get current file size
	fileInfo, err := w.f.Stat()
	if err != nil {
		return err
	}

	// Read the last few bytes to find where to insert new entries
	// We need to find the position before the closing "]" of the entries array
	readSize := int64(200) // Read last 200 bytes, should be enough to find closing brackets
	if fileInfo.Size() < readSize {
		readSize = fileInfo.Size()
	}

	// Seek to position to read from
	seekPos := fileInfo.Size() - readSize
	if _, err := w.f.Seek(seekPos, io.SeekStart); err != nil {
		return err
	}

	// Read the last part of the file
	lastBytes := make([]byte, readSize)
	n, err := w.f.Read(lastBytes)
	if err != nil && err != io.EOF {
		return err
	}
	lastBytes = lastBytes[:n]

	// If the file doesn't end as expected, fall back to rewriting the whole file
	if !strings.HasSuffix(string(lastBytes), entriesEnd) {
		return w.rewriteFile(entries)
	}

	// Encode everything first, so that a failure leaves the file untouched
	var buf bytes.Buffer
	for _, entry := range entries {
		entryBytes, err := json.MarshalIndent(entry, "      ", "  ")
		if err != nil {
			return err
		}
		buf.WriteString(",\n      ")
		buf.Write(entryBytes)
	}
	buf.WriteString(entriesEnd)

	// Overwrite the closing brackets with the new entries and close it again
	_, err = w.f.WriteAt(buf.Bytes(), fileInfo.Size()-int64(len(entriesEnd)))
	return err
}

func (w *Writer) rewriteFile(entries []*har.Entry) error {
	// Fallback method: read existing file and rewrite
	// This is the old inefficient method, but kept as fallback
	if _, err := w.f.Seek(0, 0); err != nil {
		return err
	}

	decoder := json.NewDecoder(w.f)
	var existingHar har.HAR
	if err := decoder.Decode(&existingHar); err != nil && err != io.EOF {
		return err
	}

	// Merge entries
	if existingHar.Log != nil {
		existingHar.Log.Entries = append(existingHar.Log.Entries, entries...)
	} else {
		// This shouldn't happen in normal flow, but handle it
		existingHar = har.HAR{
			Log: &har.Log{
				Version: "1.2",
				Creator: &har.Creator{
					Name:    "proxify",
					Version: "1.0",
				},
				Entries: entries,
			},
		}
	}

	// Truncate and rewrite
	if err := w.f.Truncate(0); err != nil {
		return err
	}
	if _, err := w.f.Seek(0, 0); err != nil {
		return err
	}

	encoder := json.NewEncoder(w.f)
	encoder.SetIndent("", "  ")
	return encoder.Encode(existingHar)
}

func (l *Logger) Close() error {
	close(l.done)
	l.wg.Wait()
	if err := l.Flush(); err != nil {
		gologger.Error().Msgf("Could not flush HAR log on close: %s\n", err)
	}
	return l.writer.f.Close()
}
