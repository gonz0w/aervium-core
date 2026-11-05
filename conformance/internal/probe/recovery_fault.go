// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

var errResponseWithheld = errors.New("operator intentionally withheld committed response")

// Observations stay in memory solely to prove the fault boundary and reconcile
// public reads. No response, signing header, key ID or secret is a report field.
type withheldObservation struct {
	userID, roleID, keyID, secret string
}

type withholdingTransport struct {
	base      http.RoundTripper
	action    string
	attempts  atomic.Uint32
	committed bool
	observed  withheldObservation
}

func (w *withholdingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w.attempts.Add(1)
	response, err := w.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
	closeErr := response.Body.Close()
	var decoded struct {
		UserID string `xml:"CreateUserResult>User>UserId"`
		RoleID string `xml:"CreateRoleResult>Role>RoleId"`
		Key    struct {
			ID     string `xml:"AccessKeyId"`
			Secret string `xml:"SecretAccessKey"`
		} `xml:"CreateAccessKeyResult>AccessKey"`
	}
	w.committed = readErr == nil && closeErr == nil && len(data) <= 64<<10 && response.StatusCode == http.StatusOK && response.Close && correlatedIAM(data, response.Header.Get("X-Amzn-Requestid"), w.action) && xml.Unmarshal(data, &decoded) == nil
	w.observed = withheldObservation{decoded.UserID, decoded.RoleID, decoded.Key.ID, decoded.Key.Secret}
	// The dedicated transport has keep-alives disabled: EOF/Close closes this
	// connection. Application SDK deserialization never receives the response.
	return nil, errResponseWithheld
}

func withholdMutation(ctx context.Context, f Fixture, action string, call func(*iam.Client) error) (withheldObservation, bool) {
	client, credentials, closeClient := newClient(f)
	defer closeClient()
	guard := client.Transport.(guardedTransport)
	guard.base.DisableKeepAlives = true
	fault := &withholdingTransport{base: guard, action: action}
	client.Transport = fault
	sdk := iam.NewFromConfig(aws.Config{Region: f.bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *iam.Options) { o.BaseEndpoint = aws.String(f.bundle.IAMEndpoint) })
	err := call(sdk)
	return fault.observed, fault.committed && fault.attempts.Load() == 1 && errors.Is(err, errResponseWithheld) && ctx.Err() == nil
}

// truncatedPost signs a complete valid request, sends only part of its declared
// body, and closes the TLS write direction. A correlated parser rejection is a
// barrier before subsequent public state assertions, rather than a timed sleep.
func truncatedPost(ctx context.Context, f Fixture, c aws.Credentials, params url.Values) bool {
	if !loopbackEndpoint(f.bundle.IAMEndpoint) {
		return false
	}
	payload := params.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.bundle.IAMEndpoint, strings.NewReader(payload))
	if err != nil {
		return false
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hash := sha256.Sum256([]byte(payload))
	if v4.NewSigner().SignHTTP(ctx, c, request, hex.EncodeToString(hash[:]), "iam", f.bundle.Region, time.Now()) != nil {
		return false
	}
	var wire bytes.Buffer
	if request.Write(&wire) != nil {
		return false
	}
	start := bytes.Index(wire.Bytes(), []byte("\r\n\r\n")) + 4
	if start < 4 || len(payload) < 2 || wire.Len() != start+len(payload) {
		return false
	}
	target, _ := url.Parse(f.bundle.IAMEndpoint)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(f.ca) {
		return false
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	socket, err := dialer.DialContext(ctx, "tcp", target.Host)
	if err != nil {
		return false
	}
	defer socket.Close()
	deadline := time.Now().Add(10 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if socket.SetDeadline(deadline) != nil {
		return false
	}
	partial := wire.Bytes()[:start+len(payload)/2]
	written, err := socket.Write(partial)
	if err != nil || written != len(partial) {
		return false
	}
	connection, ok := socket.(*tls.Conn)
	if !ok || connection.CloseWrite() != nil {
		return false
	}
	response, err := http.ReadResponse(bufio.NewReader(io.LimitReader(socket, 64<<10+1)), request)
	if err != nil {
		return false
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
	closeErr := response.Body.Close()
	return readErr == nil && closeErr == nil && response.StatusCode == http.StatusBadRequest && queryErrorEnvelope(data, "iam", response.StatusCode, "InvalidParameterValue", response.Header.Get("X-Amzn-Requestid"))
}
