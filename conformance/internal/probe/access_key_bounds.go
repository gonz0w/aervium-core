// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// Well-formed boundary IDs are known absent from the complete key inventory;
// malformed IDs/status must fail validation without changing either live key.
func checkAccessKeyInputBounds(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	if len(users) != 2 || len(keys) != 2 || keys[0] == nil || keys[1] == nil {
		return false
	}
	var requests []userKeyRejection
	for _, action := range []string{"UpdateAccessKey", "DeleteAccessKey"} {
		for _, keyID := range []struct {
			value string
			valid bool
		}{
			{strings.Repeat("A", 15), false},
			{strings.Repeat("A", 15) + "_", true},
			{strings.Repeat("A0_", 42) + "A0", true},
			{strings.Repeat("A", 129), false},
			{strings.Repeat("A", 15) + "!", false},
			{strings.Repeat("A", 14) + "é", false},
		} {
			params := url.Values{"Action": {action}, "Version": {"2010-05-08"}, "UserName": {aws.ToString(users[1].UserName)}, "AccessKeyId": {keyID.value}}
			if action == "UpdateAccessKey" {
				params.Set("Status", "Inactive")
			}
			code, status := "ValidationError", http.StatusBadRequest
			if keyID.valid {
				code, status = "NoSuchEntity", http.StatusNotFound
			}
			requests = append(requests, userKeyRejection{bootstrap, params, code, status})
		}
	}
	for _, status := range []string{"active", "inactive", "Active ", "Broken"} {
		params := url.Values{"Action": {"UpdateAccessKey"}, "Version": {"2010-05-08"}, "UserName": {aws.ToString(users[1].UserName)}, "AccessKeyId": {aws.ToString(keys[0].AccessKeyId)}, "Status": {status}}
		requests = append(requests, userKeyRejection{bootstrap, params, "ValidationError", http.StatusBadRequest})
	}
	return checkUserKeyRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy, requests)
}
