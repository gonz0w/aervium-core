// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type recoveryRoundTripFunc func(*http.Request) (*http.Response, error)

func (f recoveryRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWithholdingRejectsUnprovenCommitBoundaries(t *testing.T) {
	id := strings.Repeat("a", 32)
	_, body := successFixture("CreateUser")
	partial := `<CreateUserResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><CreateUserResult><User><UserId>synthetic-user</UserId></User></CreateUserResult><ResponseMetadata><RequestId>` + id + `</RequestId></ResponseMetadata></CreateUserResponse>`
	for _, tc := range []struct {
		name, data, requestID string
		status                int
		closed, want          bool
	}{
		{"committed-response", body, id, 200, true, true},
		{"partial-user-response", partial, id, 200, true, false},
		{"unsuccessful-status", body, id, 400, true, false},
		{"open-connection", body, id, 200, false, false},
		{"uncorrelated-request", body, strings.Repeat("b", 32), 200, true, false},
		{"wrong-action", strings.ReplaceAll(body, "CreateUser", "CreateRole"), id, 200, true, false},
		{"wrong-namespace", strings.Replace(body, "2010-05-08", "2000-01-01", 1), id, 200, true, false},
		{"malformed-body", "<", id, 200, true, false},
		{"oversized-body", strings.Repeat("x", 64<<10+1), id, 200, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault := &withholdingTransport{action: "CreateUser", base: recoveryRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Close: tc.closed, Header: http.Header{"X-Amzn-Requestid": {tc.requestID}}, Body: io.NopCloser(strings.NewReader(tc.data))}, nil
			})}
			out, err := fault.RoundTrip(&http.Request{})
			if out != nil || !errors.Is(err, errResponseWithheld) || fault.committed != tc.want || fault.attempts.Load() != 1 {
				t.Fatal("fault boundary was incorrectly accepted or exposed")
			}
		})
	}
}

func TestResponseRecoveryPublicIntegration(t *testing.T) {
	server := os.Getenv("AERVIUM_RECOVERY_SERVER")
	if server == "" {
		t.Skip("explicit Core executable required for operator integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	report := RunRecovery(ctx, server)
	if !report.Passed || len(report.Cases) != 77 || report.Endpoint != "" {
		for _, c := range report.Cases {
			if !c.Passed {
				t.Log(c.Name)
			}
		}
		t.Fatal("full lost-response recovery acceptance failed")
	}
	names := make(map[string]bool)
	for _, c := range report.Cases {
		if c.ID != "IAM-ATOMIC-001" || names[c.Name] {
			t.Fatal("ambiguous recovery case evidence")
		}
		names[c.Name] = true
	}
}
