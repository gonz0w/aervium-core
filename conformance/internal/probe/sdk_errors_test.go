// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

func TestSDKErrorContractRegressions(t *testing.T) {
	id := strings.Repeat("a", 32)
	makeError := func() *awshttp.ResponseError {
		return &awshttp.ResponseError{RequestID: id, ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: 404, Header: http.Header{"X-Amzn-Requestid": {id}}}},
			Err:      &smithy.GenericAPIError{Code: "NoSuchEntity", Message: "Synthetic missing entity.", Fault: smithy.FaultClient},
		}}
	}
	if !errorCode(fmt.Errorf("synthetic operation: %w", makeError()), "NoSuchEntity") {
		t.Fatal("M1-ERROR-001: wrapped valid SDK response rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*awshttp.ResponseError)
	}{
		{"wrong-status", func(e *awshttp.ResponseError) { e.Response.StatusCode = 400 }},
		{"success-status", func(e *awshttp.ResponseError) { e.Response.StatusCode = 200 }},
		{"server-status", func(e *awshttp.ResponseError) { e.Response.StatusCode = 500 }},
		{"wrong-code", func(e *awshttp.ResponseError) { e.Err.(*smithy.GenericAPIError).Code = "AccessDenied" }},
		{"empty-message", func(e *awshttp.ResponseError) { e.Err.(*smithy.GenericAPIError).Message = "" }},
		{"blank-message", func(e *awshttp.ResponseError) { e.Err.(*smithy.GenericAPIError).Message = " \n" }},
		{"oversized-message", func(e *awshttp.ResponseError) { e.Err.(*smithy.GenericAPIError).Message = strings.Repeat("x", 1025) }},
		{"server-fault", func(e *awshttp.ResponseError) { e.Err.(*smithy.GenericAPIError).Fault = smithy.FaultServer }},
		{"missing-api-error", func(e *awshttp.ResponseError) { e.Err = errors.New("synthetic transport failure") }},
		{"missing-response-wrapper", func(e *awshttp.ResponseError) { e.ResponseError = nil }},
		{"missing-response", func(e *awshttp.ResponseError) { e.Response = nil }},
		{"missing-http-response", func(e *awshttp.ResponseError) { e.Response.Response = nil }},
		{"missing-sdk-id", func(e *awshttp.ResponseError) { e.RequestID = "" }},
		{"invalid-sdk-id", func(e *awshttp.ResponseError) { e.RequestID = strings.Repeat("g", 32) }},
		{"missing-header", func(e *awshttp.ResponseError) { e.Response.Header = nil }},
		{"mismatched-header", func(e *awshttp.ResponseError) { e.Response.Header.Set("X-Amzn-Requestid", strings.Repeat("b", 32)) }},
		{"duplicate-header", func(e *awshttp.ResponseError) { e.Response.Header.Add("X-Amzn-Requestid", id) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := makeError()
			tc.mutate(e)
			if errorCode(e, "NoSuchEntity") {
				t.Fatal("M1-ERROR-001: corrupted SDK error accepted")
			}
		})
	}
	if errorCode(nil, "NoSuchEntity") || errorCode(errors.New("synthetic"), "NoSuchEntity") ||
		errorCode(makeError().Err, "NoSuchEntity") || errorCode(makeError(), "unknown") {
		t.Fatal("M1-ERROR-001: incomplete or unsupported expectation accepted")
	}
}

type sdkErrorTransport func(*http.Request) (*http.Response, error)

func (f sdkErrorTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Real pinned SDK serializers/deserializers execute against an in-memory
// transport. This exercises modeled and generic Query errors without network.
func TestSDKQueryErrorDecoding(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, tc := range []struct {
		service, code string
		status        int
	}{
		{"iam", "NoSuchEntity", 404}, {"iam", "EntityAlreadyExists", 409},
		{"iam", "DeleteConflict", 409}, {"iam", "LimitExceeded", 409},
		{"iam", "MalformedPolicyDocument", 400}, {"iam", "ValidationError", 400},
		{"iam", "AccessDenied", 403}, {"sts", "UnrecognizedClientException", 403},
		{"sts", "SignatureDoesNotMatch", 403}, {"sts", "AccessDenied", 403},
	} {
		t.Run(tc.service+"-"+tc.code, func(t *testing.T) {
			for _, corruption := range []string{"none", "status", "invalid-header", "different-header", "message", "missing-wire-message"} {
				t.Run(corruption, func(t *testing.T) {
					body := syntheticError(queryNamespace(tc.service), "Sender", tc.code, id)
					if corruption == "message" {
						body = strings.Replace(body, "<Message>A &amp; B are invalid.</Message>", "<Message>"+strings.Repeat("x", 1025)+"</Message>", 1)
					}
					if corruption == "missing-wire-message" {
						body = strings.Replace(body, "<Message>A &amp; B are invalid.</Message>", "<Message></Message>", 1)
					}
					status, header := tc.status, id
					if corruption == "status" {
						status = 500
					}
					if corruption == "invalid-header" {
						header = "invalid"
					}
					if corruption == "different-header" {
						header = strings.Repeat("b", 32)
					}
					client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
						return &http.Response{StatusCode: status, Header: http.Header{"X-Amzn-Requestid": {header}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
					})}
					config := aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
						Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
							return aws.Credentials{AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret"}, nil
						})}
					var err error
					if tc.service == "iam" {
						sdk := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
						_, err = sdk.GetUser(context.Background(), &iam.GetUserInput{UserName: aws.String("synthetic")})
					} else {
						sdk := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
						_, err = sdk.GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
					}
					if corruption == "none" && tc.service == "iam" && tc.code == "NoSuchEntity" {
						var modeled *iamtypes.NoSuchEntityException
						if !errors.As(err, &modeled) {
							t.Fatal("M1-ERROR-001: modeled SDK error was not decoded")
						}
					}
					// Unmodeled errors get the code as a message fallback.
					expected := corruption == "none" || corruption == "different-header" ||
						(corruption == "missing-wire-message" && !(tc.service == "iam" && tc.code == "NoSuchEntity"))
					if errorCode(err, tc.code) != expected {
						t.Fatal("M1-ERROR-001: SDK Query decoding expectation failed")
					}
				})
			}
		})
	}
}
