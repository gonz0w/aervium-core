// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func checkUserPolicyNameBounds(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	return checkUserPolicyNameLifecycle(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy) &&
		checkUserPolicyNameRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy)
}

// Prove both names absent before ownership. Duplicate an existing allowance,
// require its exact submitted text and preserve every original user/key/identity field.
func checkUserPolicyNameLifecycle(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) (passed bool) {
	if len(keys) != 2 || keys[0] == nil || aws.ToString(keys[0].AccessKeyId) == bootstrap.AccessKeyID {
		return false
	}
	names := []string{"_", strings.Repeat("z", 118) + "_+=,.@-A09"}
	baseline := userKeyBaseline(ctx, admin, user, client, bootstrap, bundle, users, keys)
	if baseline == nil {
		return false
	}
	name := aws.ToString(users[1].UserName)
	original := []knownPolicy{{"read", readPolicy}}
	if !baseline(ctx, original) {
		return false
	}
	for _, policy := range names {
		_, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, policy := range names {
			_, err := admin.DeleteUserPolicy(clean, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
			_, err = admin.GetUserPolicy(clean, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
			if !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		if !baseline(clean, original) {
			passed = false
		}
	}()
	text := original[0].text + "\n"
	for _, policy := range names {
		_, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy), PolicyDocument: aws.String(text)})
		if err != nil {
			return false
		}
		withTemporary := append(slices.Clone(original), knownPolicy{policy, text})
		slices.SortFunc(withTemporary, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		if !baseline(ctx, withTemporary) {
			return false
		}
		_, err = admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if err != nil {
			return false
		}
		_, err = admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if !errorCode(err, "NoSuchEntity") || !baseline(ctx, original) {
			return false
		}
	}
	return true
}

// Forty signed controls: five malformed names on three operations/two callers;
// admitted absent Get/Delete targets and admitted Put targets under the user.
func checkUserPolicyNameRejections(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	if len(users) != 2 || len(keys) != 2 || keys[0] == nil || aws.ToString(keys[0].AccessKeyId) == bootstrap.AccessKeyID {
		return false
	}
	issued := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	minimum, maximum := "_", strings.Repeat("z", 118)+"_+=,.@-A09"
	var requests []userKeyRejection
	for _, action := range []string{"PutUserPolicy", "GetUserPolicy", "DeleteUserPolicy"} {
		for _, name := range []string{minimum, maximum, strings.Repeat("z", 129), "", "bad name", "!", "é"} {
			valid := name == minimum || name == maximum
			for caller, signer := range []aws.Credentials{bootstrap, issued} {
				if valid && action == "PutUserPolicy" && caller == 0 {
					continue // Successful administrator Put is covered by the lifecycle.
				}
				params := url.Values{"Action": {action}, "Version": {"2010-05-08"}, "UserName": {aws.ToString(users[1].UserName)}, "PolicyName": {name}}
				if action == "PutUserPolicy" {
					params.Set("PolicyDocument", readPolicy)
				}
				code, status := "ValidationError", http.StatusBadRequest
				if valid {
					code, status = "NoSuchEntity", http.StatusNotFound
					if caller == 1 {
						code, status = "AccessDenied", http.StatusForbidden
					}
				}
				requests = append(requests, userKeyRejection{signer, params, code, status})
			}
		}
	}
	return checkUserKeyRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy, requests)
}
