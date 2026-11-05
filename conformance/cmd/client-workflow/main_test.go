// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

func TestWorkflowPrivateSchemaRejectsUnknownAndTrailingInput(t *testing.T) {
	for _, input := range []string{`{"operation":"GetCallerIdentity","debug":true}`, `{} {}`, `{"credentials":{"key":42}}`} {
		var r request
		if decode([]byte(input), &r) == nil {
			t.Fatal("invalid private input accepted")
		}
	}
	var r request
	if decode([]byte(`{"operation":"GetCallerIdentity","parameters":{},"credentials":{"key":"synthetic","secret":"synthetic","token":""},"ca":"public"}`), &r) != nil {
		t.Fatal("valid input rejected")
	}
	if _, err := invoke(context.Background(), r); err == nil {
		t.Fatal("invalid CA accepted")
	}
}

func TestWorkflowOfficialStaticProviderSendsTokenAndModeledExpiry(t *testing.T) {
	called := false
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.Host != "127.0.0.1:19444" || string(data) != "Action=GetCallerIdentity&Version=2011-06-15" || r.Header.Get("X-Amz-Security-Token") != "synthetic-session-token" || !strings.Contains(r.Header.Get("Authorization"), "Credential=TESTKEY00000000000001/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/sts/aws4_request") {
			t.Error("official signed request differs")
		}
		w.Header().Set("Content-Type", "text/xml")
		w.Header().Set("X-Amzn-Requestid", "synthetic")
		w.WriteHeader(403)
		io.WriteString(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>ExpiredTokenException</Code><Message>Synthetic expiry</Message></Error><RequestId>synthetic</RequestId></ErrorResponse>`)
	}))
	server.Listener.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:19444")
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.StartTLS()
	defer server.Close()
	cert, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	r := request{Operation: "GetCallerIdentity", Parameters: []byte(`{}`), CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))}
	r.Credentials.Key = "TESTKEY00000000000001"
	r.Credentials.Secret = "synthetic-fixture-secret"
	r.Credentials.Token = "synthetic-session-token"
	_, err = invoke(context.Background(), r)
	var api smithy.APIError
	var response *smithyhttp.ResponseError
	if !called || !errors.As(err, &api) || api.ErrorCode() != "ExpiredTokenException" || !errors.As(err, &response) || response.HTTPStatusCode() != 403 {
		t.Fatal("expiry did not reach the server and decode through official SDK")
	}
	called = false
	r.Operation = "Unreviewed"
	if _, err := invoke(context.Background(), r); err == nil || called {
		t.Fatal("unsupported operation reached network")
	}
	r.Operation = "GetCallerIdentity"
	r.Parameters = []byte(`{"Endpoint":"https://example.com"}`)
	if _, err := invoke(context.Background(), r); err == nil || called {
		t.Fatal("unknown input reached network")
	}
}
