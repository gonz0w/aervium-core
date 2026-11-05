// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

func TestSuccessEnvelopeSDKTransport(t *testing.T) {
	_, valid := successFixture("GetUser")
	ids := []string{strings.Repeat("a", 32)}
	type responseState struct {
		body   string
		status int
		ids    []string
	}
	var state atomic.Value
	state.Store(responseState{valid, 200, ids})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := state.Load().(responseState)
		for _, id := range current.ids {
			w.Header().Add("X-Amzn-Requestid", id)
		}
		w.WriteHeader(current.status)
		_, _ = io.WriteString(w, current.body)
	}))
	defer server.Close()
	fixture := Fixture{bundle: Bundle{IAMEndpoint: server.URL, STSEndpoint: "https://127.0.0.1:1", Region: "us-east-1", AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret"}, ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
	client, credentials, closeClient := newSuccessClient(fixture)
	defer closeClient()
	config := aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}
	sdk := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(server.URL) })
	call := func() error {
		_, err := sdk.GetUser(context.Background(), &iam.GetUserInput{UserName: aws.String("synthetic")})
		return err
	}
	if call() != nil {
		t.Fatal("M1-QUERY-001: valid success body was not restored for SDK decoding")
	}
	for _, tc := range []struct {
		name, data string
		status     int
		ids        []string
	}{
		{"unknown-field", strings.Replace(valid, "</User>", "<Unexpected>synthetic-private-canary</Unexpected></User>", 1), 200, ids},
		{"missing-field", strings.Replace(valid, "<Path>/</Path>", "", 1), 200, ids},
		{"duplicate-id", strings.Replace(valid, "</ResponseMetadata>", "<RequestId>extra</RequestId></ResponseMetadata>", 1), 200, ids},
		{"wrong-status", valid, 201, ids},
		{"duplicate-header", valid, 200, []string{ids[0], ids[0]}},
		{"oversized", strings.Repeat(" ", successBodyLimit) + valid, 200, ids},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state.Store(responseState{tc.data, tc.status, tc.ids})
			err := call()
			if err == nil || strings.Contains(err.Error(), "private-canary") {
				t.Fatal("M1-QUERY-001: malformed success passed or payload leaked")
			}
		})
	}
	// Confirm ordinary client decoding is deliberately unchanged: the SDK
	// ignores this extra modeled-unknown element without the opt-in wire guard.
	state.Store(responseState{strings.Replace(valid, "</User>", "<Unexpected>extra</Unexpected></User>", 1), 200, ids})
	plain, _, closePlain := newClient(fixture)
	defer closePlain()
	config.HTTPClient = plain
	ordinary := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(server.URL) })
	if _, err := ordinary.GetUser(context.Background(), &iam.GetUserInput{UserName: aws.String("synthetic")}); err != nil {
		t.Fatal("M1-QUERY-001: ordinary SDK transport unexpectedly changed")
	}
}
