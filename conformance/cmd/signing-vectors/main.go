// SPDX-License-Identifier: BSD-3-Clause
// Generate synthetic offline vectors with the independent, pinned AWS signer.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

type vector struct {
	Name    string      `json:"name"`
	Service string      `json:"service"`
	Method  string      `json:"method"`
	URL     string      `json:"url"`
	Body    string      `json:"body"`
	Headers http.Header `json:"headers"`
	Token   string      `json:"token,omitempty"`
}

func main() {
	if err := generate(); err != nil {
		fmt.Fprintln(os.Stderr, "Synthetic vector generation failed.")
		os.Exit(1)
	}
}

func generate() error {
	const key = "TESTKEY00000000000001"
	const secret = "synthetic-fixture-secret"
	const token = "synthetic-session-token"
	const date = "2026-10-01T12:00:00Z"
	when, err := time.Parse(time.RFC3339, date)
	if err != nil {
		return err
	}
	vectors := []vector{
		{Name: "post", Service: "sts", Method: "POST", URL: "https://sts.bsdcloud.test:9444/", Body: "Action=GetCallerIdentity&Version=2011-06-15"},
		{Name: "get", Service: "sts", Method: "GET", URL: "https://sts.bsdcloud.test:9444/?Version=2011-06-15&Action=GetCallerIdentity"},
		{Name: "whitespace", Service: "sts", Method: "POST", URL: "https://sts.bsdcloud.test:9444/", Body: "Action=GetCallerIdentity&Version=2011-06-15", Headers: http.Header{"X-Fixture": {"  one   two  ", "three"}}},
		{Name: "query-encoding", Service: "sts", Method: "GET", URL: "https://sts.bsdcloud.test:9444/?Version=2011-06-15&Action=GetCallerIdentity&Extra=two%20words&Extra=two%2Fwords&Empty=&UTF8=%CE%B2"},
		{Name: "session", Service: "sts", Method: "POST", URL: "https://sts.bsdcloud.test:9444/", Body: "Action=GetCallerIdentity&Version=2011-06-15", Token: token},
		{Name: "iam", Service: "iam", Method: "POST", URL: "https://iam.bsdcloud.test:9443/", Body: "Action=GetUser&Version=2010-05-08"},
	}
	for i := range vectors {
		item := &vectors[i]
		request, err := http.NewRequest(item.Method, item.URL, strings.NewReader(item.Body))
		if err != nil {
			return err
		}
		if item.Headers != nil {
			request.Header = item.Headers.Clone()
		}
		if item.Method == http.MethodPost {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		hash := sha256.Sum256([]byte(item.Body))
		err = v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: key, SecretAccessKey: secret, SessionToken: item.Token},
			request, hex.EncodeToString(hash[:]), item.Service, "us-east-1", when)
		if err != nil {
			return err
		}
		item.URL, item.Headers = request.URL.String(), request.Header
	}
	result := struct {
		SchemaVersion int      `json:"schema_version"`
		SDKModule     string   `json:"sdk_module"`
		SignerModule  string   `json:"signer_module"`
		Date          string   `json:"date"`
		KeyID         string   `json:"key_id"`
		Secret        string   `json:"secret"`
		Vectors       []vector `json:"vectors"`
	}{1, "github.com/aws/aws-sdk-go-v2@v1.47.1", "github.com/aws/smithy-go@v1.28.1", date, key, secret, vectors}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	// #nosec G117 -- This generator emits only fixed synthetic test credentials; it accepts no credentials as input.
	return encoder.Encode(result)
}
