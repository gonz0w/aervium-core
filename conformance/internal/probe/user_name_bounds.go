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

// The ten existingUserNameType inputs admit 65..128 characters; CreateUser
// remains capped at 64. Complete known inventory proves these targets absent.
func checkExistingUserNameBounds(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	if len(users) != 2 || len(keys) != 2 || keys[0] == nil {
		return false
	}
	for _, known := range users {
		if len(aws.ToString(known.UserName)) > 64 {
			return false
		}
	}
	ordinary := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	var requests []userKeyRejection
	for _, action := range []string{"GetUser", "DeleteUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "GetUserPolicy", "ListUserPolicies", "DeleteUserPolicy"} {
		for _, target := range []string{strings.Repeat("z", 65), strings.Repeat("z", 118) + "_+=,.@-A09", strings.Repeat("z", 129)} {
			for _, signer := range []aws.Credentials{bootstrap, ordinary} {
				if len(target) == 129 && signer.AccessKeyID == ordinary.AccessKeyID {
					continue
				}
				params := url.Values{"Action": {action}, "Version": {"2010-05-08"}, "UserName": {target}}
				if action == "UpdateAccessKey" || action == "DeleteAccessKey" {
					params.Set("AccessKeyId", aws.ToString(keys[0].AccessKeyId))
				}
				if action == "UpdateAccessKey" {
					params.Set("Status", "Inactive")
				}
				if action == "PutUserPolicy" || action == "GetUserPolicy" || action == "DeleteUserPolicy" {
					params.Set("PolicyName", "read")
				}
				if action == "PutUserPolicy" {
					params.Set("PolicyDocument", readPolicy)
				}
				code, status := "ValidationError", http.StatusBadRequest
				if len(target) <= 128 {
					code, status = "NoSuchEntity", http.StatusNotFound
					if signer.AccessKeyID == ordinary.AccessKeyID {
						code, status = "AccessDenied", http.StatusForbidden
					}
				}
				requests = append(requests, userKeyRejection{signer, params, code, status})
			}
		}
	}
	for _, size := range []int{65, 128, 129} {
		params := url.Values{"Action": {"CreateUser"}, "Version": {"2010-05-08"}, "UserName": {strings.Repeat("z", size)}}
		requests = append(requests, userKeyRejection{bootstrap, params, "ValidationError", http.StatusBadRequest})
	}
	return checkUserKeyRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy, requests)
}
