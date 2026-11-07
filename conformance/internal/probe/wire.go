// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func signedIAM(ctx context.Context, client *http.Client, credentials aws.Credentials, endpoint, region, method string, parameters url.Values) ([]byte, int, string, bool) {
	return signedQuery(ctx, client, credentials, endpoint, region, "iam", method, parameters)
}
func signedQuery(ctx context.Context, client *http.Client, credentials aws.Credentials, endpoint, region, service, method string, parameters url.Values) ([]byte, int, string, bool) {
	payload := parameters.Encode()
	target := endpoint
	if method == "GET" {
		target = strings.TrimSuffix(endpoint, "/") + "/?" + payload
		payload = ""
	}
	request, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(payload))
	if err != nil {
		return nil, 0, "", false
	}
	if method == "POST" {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	hash := sha256.Sum256([]byte(payload))
	if v4.NewSigner().SignHTTP(ctx, credentials, request, hex.EncodeToString(hash[:]), service, region, time.Now()) != nil {
		return nil, 0, "", false
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, "", false
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
	closeErr := response.Body.Close()
	return data, response.StatusCode, response.Header.Get("X-Amzn-Requestid"), readErr == nil && closeErr == nil && len(data) <= 64<<10 && len(response.Header.Values("X-Amzn-Requestid")) == 1
}
func correlatedIAM(data []byte, id string, action string) bool {
	return querySuccessEnvelope(data, "iam", 200, action, id)
}
