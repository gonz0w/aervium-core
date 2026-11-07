// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func TestRoleNameBoundsBaselineGuards(t *testing.T) {
	for _, mode := range []string{"minimum-present", "maximum-present-uppercase", "bad-trust-encoding", "missing-trust", "same-signer", "missing-token", "missing-role", "missing-policy", "unordered-policies"} {
		t.Run(mode, func(t *testing.T) {
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader"), AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("*")))}}
			original := []knownPolicy{{"read", "synthetic-read"}, {"second", "synthetic-second"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-token"}
			switch mode {
			case "minimum-present":
				roles[0].RoleName = aws.String("_")
			case "maximum-present-uppercase":
				roles[1].RoleName = aws.String(strings.Repeat("Z", 54) + "_+=,.@-A09")
			case "bad-trust-encoding":
				roles[1].AssumeRolePolicyDocument = aws.String("%")
			case "missing-trust":
				roles[1].AssumeRolePolicyDocument = nil
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "missing-role":
				roles = roles[:1]
			case "missing-policy":
				original = original[:1]
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid independently known baseline reached the transport")
				return nil, context.Canceled
			})}
			sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
				Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return bootstrap, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			if checkRoleNameBounds(context.Background(), sdk, sdk, client, bootstrap, issued, Bundle{}, roles, original) {
				t.Fatal("invalid baseline passed")
			}
		})
	}
}
