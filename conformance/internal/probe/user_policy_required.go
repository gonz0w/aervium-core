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

// Reject one missing/empty user-policy field at a time, preserving known users,
// keys, documents and the existing deny/identity behavior. No resource is owned.
func checkRequiredUserPolicyInputs(ctx context.Context, admin, user *iam.Client, identity *sts.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, key *types.AccessKey, original []knownPolicy) (passed bool) {
	if len(users) != 2 || len(original) != 2 || original[0].name >= original[1].name || client == nil || user == nil || identity == nil || key == nil {
		return false
	}
	name, other := aws.ToString(users[1].UserName), aws.ToString(users[0].UserName)
	// Read only the known bootstrap policy name. Its document is a public
	// baseline, not a server-provided name to walk or mutate.
	snapshot, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(other), PolicyName: aws.String("bootstrap-admin")})
	if err != nil || snapshot == nil {
		return false
	}
	text, err := url.QueryUnescape(aws.ToString(snapshot.PolicyDocument))
	if err != nil || !json.Valid([]byte(text)) || !userPolicyFields(snapshot, other, "bootstrap-admin", text) {
		return false
	}
	bootstrapPolicy := []knownPolicy{{"bootstrap-admin", text}}
	preserved := func(read context.Context) bool {
		all, err := admin.ListUsers(read, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
		if err != nil || !userPageFields(all, users, false) || !keysPreserved(read, admin, name, []knownKey{{key, types.StatusTypeActive}}) || !userPoliciesPreserved(read, admin, name, original) {
			return false
		}
		if !userPoliciesPreserved(read, admin, other, bootstrapPolicy) {
			return false
		}
		_, err = user.GetUser(read, &iam.GetUserInput{})
		if !errorCode(err, "AccessDenied") {
			return false
		}
		caller, err := identity.GetCallerIdentity(read, &sts.GetCallerIdentityInput{})
		return err == nil && callerIdentityFields(caller, bundle.Account, aws.ToString(users[1].UserId), aws.ToString(users[1].Arn))
	}
	if !preserved(ctx) {
		return false
	}
	// Final verification uses an independent deadline after cancellation or a
	// lost response. Never delete/replace an original or unknown policy to repair
	// a failed assertion; the outer workflow owns resource/process teardown.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !preserved(clean) {
			passed = false
		}
	}()
	for _, operation := range []struct {
		action   string
		valid    url.Values
		required []string
	}{
		{"PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {original[0].name}, "PolicyDocument": {original[0].text}}, []string{"UserName", "PolicyName", "PolicyDocument"}},
		{"GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {original[0].name}}, []string{"UserName", "PolicyName"}},
		{"ListUserPolicies", url.Values{"UserName": {name}}, []string{"UserName"}},
		{"DeleteUserPolicy", url.Values{"UserName": {name}, "PolicyName": {original[0].name}}, []string{"UserName", "PolicyName"}},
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
				data, status, id, ok := signedIAM(ctx, client, bootstrap, bundle.IAMEndpoint, bundle.Region, "POST", parameters)
				if !ok || status != http.StatusBadRequest || !queryErrorEnvelope(data, "iam", status, "ValidationError", id) || !preserved(ctx) {
					return false
				}
			}
		}
	}
	return true
}
