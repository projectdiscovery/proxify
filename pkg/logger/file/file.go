package file

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/projectdiscovery/proxify/pkg/types"
	fileutil "github.com/projectdiscovery/utils/file"
)

// Options required for file export
type Options struct {
	// OutputFolder is the folder where the logs will be stored
	OutputFolder string `yaml:"output-folder"`
	// OutputFile is the file where the jsonl logs will be stored
	OutputFile  string `yaml:"output-file"`
	OutputJsonl bool   `yaml:"output-jsonl"`
}

// Client type for file based logging
type Client struct {
	options *Options
}

// New creates and returns a new client for file based logging
func New(option *Options) (*Client, error) {
	client := &Client{options: option}
	if option.OutputFolder != "" {
		if err := fileutil.CreateFolder(option.OutputFolder); err != nil {
			return client, err
		}
	}
	if option.OutputFile != "" {
		file, err := os.Create(option.OutputFile)
		if err != nil {
			return client, err
		}
		defer func() {
			_ = file.Close()
		}()
	}
	return client, nil
}

// Store writes the log to the file
func (c *Client) Save(data types.HTTPTransaction) error {
	var err error
	logFile := fmt.Sprintf("%s.%s", sanitizeFileName(data.Name), "txt")
	if c.options.OutputFolder != "" {
		// the name holds client data: never write outside the folder
		if filepath.Dir(filepath.Join(c.options.OutputFolder, data.Name+".txt")) != filepath.Clean(c.options.OutputFolder) {
			return fmt.Errorf("invalid log file name %q", data.Name+".txt")
		}
		logPath := filepath.Join(c.options.OutputFolder, logFile)
		if filepath.Dir(logPath) != filepath.Clean(c.options.OutputFolder) {
			return fmt.Errorf("invalid log file name %q", logFile)
		}
		err = c.writeToFile(logPath, string(data.RawData))
	}
	if c.options.OutputFile != "" && len(data.Data) > 0 {
		err = c.writeToFile(c.options.OutputFile, data.DataString)
	}
	return err
}

// sanitizeFileName keeps a log file name inside the output folder: the name
// is built from the request host, which a proxy client controls.
func sanitizeFileName(name string) string {
	name = strings.TrimLeft(name, ".")
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, name)
}

func (c *Client) writeToFile(filepath, content string) error {
	f, err := os.OpenFile(filepath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	// write to file
	if _, err := fmt.Fprint(f, content); err != nil {
		return err
	}
	return f.Close()
}
