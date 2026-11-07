// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Required user/key fields must reject without changing either user, any known
// key, or policy. Both probe credentials must remain usable. No resource is owned.
func checkRequiredUserKeyInputs(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	if len(users) != 2 || len(keys) != 2 || keys[0] == nil || client == nil || user == nil {
		return false
	}
	var requests []userKeyRejection
	for _, operation := range []struct {
		action   string
		valid    url.Values
		required []string
	}{
		{"CreateUser", url.Values{"UserName": {aws.ToString(users[1].UserName) + "-required"}, "Path": {aws.ToString(users[1].Path)}}, []string{"UserName"}},
		{"DeleteUser", url.Values{"UserName": {aws.ToString(users[1].UserName)}}, []string{"UserName"}},
		{"UpdateAccessKey", url.Values{"UserName": {aws.ToString(users[1].UserName)}, "AccessKeyId": {aws.ToString(keys[0].AccessKeyId)}, "Status": {"Inactive"}}, []string{"AccessKeyId", "Status"}},
		{"DeleteAccessKey", url.Values{"UserName": {aws.ToString(users[1].UserName)}, "AccessKeyId": {aws.ToString(keys[0].AccessKeyId)}}, []string{"AccessKeyId"}},
	} {
		for _, field := range operation.required {
			for _, empty := range []bool{false, true} {
				parameters := url.Values{"Action": {operation.action}, "Version": {"2010-05-08"}}
				for key, values := range operation.valid {
					parameters[key] = append([]string(nil), values...)
				}
				if empty {
					parameters.Set(field, "")
				} else {
					parameters.Del(field)
				}
				requests = append(requests, userKeyRejection{bootstrap, parameters, "ValidationError", http.StatusBadRequest})
			}
		}
	}
	return checkUserKeyRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy, requests)
}

// Empty optional UserName is distinct from omission; missing targets must not
// bypass either authorization or existence checks under the two IAM identities.
func checkOptionalUserKeyTargets(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	if len(users) != 2 || len(keys) != 2 || keys[0] == nil {
		return false
	}
	ordinary := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	var requests []userKeyRejection
	for _, action := range []string{"GetUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey"} {
		for _, signer := range []aws.Credentials{bootstrap, ordinary} {
			for _, target := range []string{"", aws.ToString(users[1].UserName) + "-missing"} {
				params := url.Values{"Action": {action}, "Version": {"2010-05-08"}, "UserName": {target}}
				if action == "UpdateAccessKey" || action == "DeleteAccessKey" {
					params.Set("AccessKeyId", aws.ToString(keys[0].AccessKeyId))
				}
				if action == "UpdateAccessKey" {
					params.Set("Status", "Inactive")
				}
				code, status := "ValidationError", http.StatusBadRequest
				if target != "" {
					code, status = "NoSuchEntity", http.StatusNotFound
					if signer.AccessKeyID == ordinary.AccessKeyID {
						code, status = "AccessDenied", http.StatusForbidden
					}
				}
				requests = append(requests, userKeyRejection{signer, params, code, status})
			}
		}
	}
	return checkUserKeyRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy, requests)
}

type userKeyRejection struct {
	credentials aws.Credentials
	parameters  url.Values
	code        string
	status      int
}

// These batches use the same complete public baseline and bounded independent
// final verification. The required batch retains its exact requests and bound.
func checkUserKeyRejections(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string,
	requests []userKeyRejection) (passed bool) {
	if len(requests) == 0 {
		return false
	}
	baseline := userKeyBaseline(ctx, admin, user, client, bootstrap, bundle, users, keys)
	if baseline == nil {
		return false
	}
	preserved := func(read context.Context) bool {
		return baseline(read, []knownPolicy{{"read", readPolicy}})
	}
	if !preserved(ctx) {
		return false
	}
	// Final verification uses an independent deadline after cancellation or a
	// lost response. Never mutate original or unknown resources to repair
	// a failed assertion; the outer workflow owns resource/process teardown.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !preserved(clean) {
			passed = false
		}
	}()
	for _, request := range requests {
		data, status, id, ok := signedIAM(ctx, client, request.credentials, bundle.IAMEndpoint, bundle.Region, "POST", request.parameters)
		if !ok || status != request.status || !queryErrorEnvelope(data, "iam", status, request.code, id) || !preserved(ctx) {
			return false
		}
	}
	return true
}

// Capture independently known bootstrap state and build the complete public
// user/key baseline. Temporary policy lifecycles supply their expected names/texts;
// earlier rejection batches retain exactly one read policy and their request bounds.
func userKeyBaseline(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey) func(context.Context, []knownPolicy) bool {
	if len(users) != 2 || len(keys) != 2 || admin == nil || client == nil || user == nil {
		return nil
	}
	name, other := aws.ToString(users[1].UserName), aws.ToString(users[0].UserName)
	if !accessKeyFields(keys[0], name) || !accessKeyFields(keys[1], name) || aws.ToString(keys[0].AccessKeyId) == aws.ToString(keys[1].AccessKeyId) {
		return nil
	}
	var identities []*sts.Client
	var original []knownKey
	for _, key := range keys {
		credentials := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKeyId), SecretAccessKey: aws.ToString(key.SecretAccessKey)}
		identities = append(identities, sts.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) }))
		original = append(original, knownKey{key, types.StatusTypeActive})
	}
	// Read only the known bootstrap policy name. Its document is a public
	// baseline, not a server-provided name to walk or mutate.
	snapshot, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(other), PolicyName: aws.String("bootstrap-admin")})
	if err != nil || snapshot == nil {
		return nil
	}
	text, err := url.QueryUnescape(aws.ToString(snapshot.PolicyDocument))
	if err != nil || !json.Valid([]byte(text)) || !userPolicyFields(snapshot, other, "bootstrap-admin", text) {
		return nil
	}
	bootstrapPolicy := []knownPolicy{{"bootstrap-admin", text}}
	// Capture the date only for the single independently known bootstrap key.
	listed, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(other)})
	if err != nil || listed == nil || len(listed.AccessKeyMetadata) != 1 || listed.IsTruncated || listed.Marker != nil {
		return nil
	}
	metadata := listed.AccessKeyMetadata[0]
	if aws.ToString(metadata.UserName) != other || aws.ToString(metadata.AccessKeyId) != bootstrap.AccessKeyID || metadata.Status != types.StatusTypeActive || !validCreateDate(metadata.CreateDate) {
		return nil
	}
	bootstrapKey := &types.AccessKey{UserName: aws.String(other), AccessKeyId: aws.String(bootstrap.AccessKeyID), CreateDate: metadata.CreateDate, Status: types.StatusTypeActive}
	return func(read context.Context, policies []knownPolicy) bool {
		all, err := admin.ListUsers(read, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
		if err != nil || !userPageFields(all, users, false) || !keysPreserved(read, admin, name, original) || !keysPreserved(read, admin, other, []knownKey{{bootstrapKey, types.StatusTypeActive}}) || !userPoliciesPreserved(read, admin, name, policies) {
			return false
		}
		if !userPoliciesPreserved(read, admin, other, bootstrapPolicy) {
			return false
		}
		got, err := user.GetUser(read, &iam.GetUserInput{})
		if err != nil || got == nil || !sameUserFields(got.User, &users[1]) {
			return false
		}
		for _, identity := range identities {
			caller, err := identity.GetCallerIdentity(read, &sts.GetCallerIdentityInput{})
			if err != nil || !callerIdentityFields(caller, bundle.Account, aws.ToString(users[1].UserId), aws.ToString(users[1].Arn)) {
				return false
			}
		}
		return true
	}
}
