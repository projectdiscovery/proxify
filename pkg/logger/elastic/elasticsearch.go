package elastic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"time"

	elasticsearch "github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/esapi"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/proxify/pkg/types"
)

// Options contains necessary options required for elasticsearch communication
type Options struct {
	// Address for elasticsearch instance
	Addr string `yaml:"addr"`
	// SSL enables ssl for elasticsearch connection
	SSL bool `yaml:"ssl"`
	// InsecureSkipVerify turns off certificate verification for the
	// elasticsearch connection.
	InsecureSkipVerify bool `yaml:"insecure-skip-verify"`
	// Deprecated: use InsecureSkipVerify. Despite its name, setting it turns
	// certificate verification off, which existing configs rely on.
	SSLVerification bool `yaml:"ssl-verification,omitempty"`
	// Username for the elasticsearch instance
	Username string `yaml:"username"`
	// Password is the password for elasticsearch instance
	Password string `yaml:"password"`
	// IndexName is the name of the elasticsearch index
	IndexName string `yaml:"index-name"`
}

// Client type for elasticsearch
type Client struct {
	index    string
	options  *Options
	esClient *elasticsearch.Client
}

// New creates and returns a new client for elasticsearch
func New(option *Options) (*Client, error) {
	scheme := "http://"
	if option.SSL {
		scheme = "https://"
	}

	skipVerify := option.InsecureSkipVerify
	if option.SSLVerification {
		gologger.Warning().Msgf("Elasticsearch export: ssl-verification is deprecated and turns certificate verification off, use insecure-skip-verify instead\n")
		skipVerify = true
	}

	elasticsearchClient, err := elasticsearch.NewClient(elasticsearch.Config{
		Addresses: []string{scheme + option.Addr},
		Username:  option.Username,
		Password:  option.Password,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: skipVerify,
			},
		},
	})
	if err != nil {
		return nil, errors.Wrap(err, "error creating elasticsearch client")
	}
	client := &Client{
		esClient: elasticsearchClient,
		index:    option.IndexName,
		options:  option,
	}
	return client, nil

}

// Store saves a passed log event in elasticsearch
func (c *Client) Save(data types.HTTPTransaction) error {
	var doc map[string]interface{}
	if data.Userdata.HasResponse {
		doc = map[string]interface{}{
			"response":  data.DataString,
			"timestamp": time.Now().Format(time.RFC3339),
		}
	} else {
		doc = map[string]interface{}{
			"request":   data.DataString,
			"timestamp": time.Now().Format(time.RFC3339),
		}
	}

	body, err := json.Marshal(&map[string]interface{}{
		"doc":           doc,
		"doc_as_upsert": true,
	})
	if err != nil {
		return err
	}
	updateRequest := esapi.UpdateRequest{
		Index:      c.index,
		DocumentID: data.Name,
		Body:       bytes.NewReader(body),
	}
	res, err := updateRequest.Do(context.Background(), c.esClient)
	if err != nil {
		return errors.New("error thrown by elasticsearch: " + err.Error())
	}
	if res == nil {
		return errors.New("error thrown by elasticsearch: empty response")
	}
	if res.Body != nil {
		defer func() { _ = res.Body.Close() }()
	}
	if res.StatusCode >= 300 {
		return errors.New("elasticsearch responded with an error: " + string(res.String()))
	}
	if res.Body == nil {
		return nil
	}
	// Drain response to reuse connection
	_, er := io.Copy(io.Discard, res.Body)
	return er
}
