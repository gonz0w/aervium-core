// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// A role session must select a user explicitly even when that user's key actions
// are allowed. Own only a proven-absent policy and one fully validated new key.
func checkSessionKeyTargets(ctx context.Context, admin, session *iam.Client, userSTS, sessionSTS *sts.Client,
	makeSTS func(aws.Credentials) *sts.Client, client *http.Client, credentials aws.Credentials, bundle Bundle,
	user *types.User, original *types.AccessKey, roles []types.Role, policies []knownPolicy,
	sessionID, sessionARN string) (passed bool) {
	const policyName = "key-targets"
	if user == nil || !accessKeyFields(original, aws.ToString(user.UserName)) || len(roles) != 2 ||
		len(policies) != 2 || policies[0].name != "read" || policies[1].name != "second" ||
		admin == nil || session == nil || userSTS == nil || sessionSTS == nil || makeSTS == nil || client == nil || credentials.SessionToken == "" {
		return false
	}
	name, role := aws.ToString(user.UserName), aws.ToString(roles[1].RoleName)
	grant := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"` + aws.ToString(user.Arn) + `"}}`
	grantedPolicies := append([]knownPolicy{{policyName, grant}}, policies...)
	originalKeys := []knownKey{{original, types.StatusTypeActive}}
	preserved := func(read context.Context, keys []knownKey, granted bool) bool {
		all, err := admin.ListRoles(read, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(all, roles) {
			return false
		}
		wantPolicies := policies
		if granted {
			wantPolicies = grantedPolicies
		}
		if !rolePoliciesPreserved(read, admin, role, wantPolicies) {
			return false
		}
		empty, err := admin.ListRolePolicies(read, &iam.ListRolePoliciesInput{RoleName: roles[0].RoleName})
		if err != nil || empty == nil || !policyNamesFields(empty.PolicyNames, empty.IsTruncated, empty.Marker, nil) ||
			!userPreserved(read, admin, user) || !keysPreserved(read, admin, name, keys) {
			return false
		}
		if granted && !keysPreserved(read, session, name, keys) {
			return false
		}
		got, err := session.GetRole(read, &iam.GetRoleInput{RoleName: roles[1].RoleName})
		if err != nil || got == nil || !sameRoleFields(got.Role, &roles[1]) {
			return false
		}
		identity, err := userSTS.GetCallerIdentity(read, &sts.GetCallerIdentityInput{})
		if err != nil || !callerIdentityFields(identity, bundle.Account, aws.ToString(user.UserId), aws.ToString(user.Arn)) {
			return false
		}
		identity, err = sessionSTS.GetCallerIdentity(read, &sts.GetCallerIdentityInput{})
		return err == nil && callerIdentityFields(identity, bundle.Account, sessionID, sessionARN)
	}
	// Exact original policy inventory proves the temporary name absent before any
	// write. Never replace an original or adopt a lost/faulty key response.
	if !preserved(ctx, originalKeys, false) {
		return false
	}
	var owned *types.AccessKey
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		ok := true
		if owned != nil {
			_, err := admin.DeleteAccessKey(clean, &iam.DeleteAccessKeyInput{UserName: user.UserName, AccessKeyId: owned.AccessKeyId})
			ok = err == nil || errorCode(err, "NoSuchEntity")
		}
		_, err := admin.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: roles[1].RoleName, PolicyName: aws.String(policyName)})
		ok = (err == nil || errorCode(err, "NoSuchEntity")) && ok
		if !preserved(clean, originalKeys, false) || !ok {
			passed = false
		}
	}()
	_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: roles[1].RoleName, PolicyName: aws.String(policyName), PolicyDocument: aws.String(grant)})
	if err != nil || !preserved(ctx, originalKeys, true) {
		return false
	}
	for _, operation := range []struct {
		action string
		fields url.Values
	}{
		{"CreateAccessKey", url.Values{}},
		{"ListAccessKeys", url.Values{}},
		{"UpdateAccessKey", url.Values{"AccessKeyId": {aws.ToString(original.AccessKeyId)}, "Status": {"Inactive"}}},
		{"DeleteAccessKey", url.Values{"AccessKeyId": {aws.ToString(original.AccessKeyId)}}},
	} {
		for _, empty := range []bool{false, true} {
			params := url.Values{"Action": {operation.action}, "Version": {"2010-05-08"}}
			for key, values := range operation.fields {
				params[key] = append([]string(nil), values...)
			}
			if empty {
				params.Set("UserName", "")
			}
			data, status, id, ok := signedIAM(ctx, client, credentials, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !ok || status != http.StatusBadRequest || !queryErrorEnvelope(data, "iam", status, "ValidationError", id) || !preserved(ctx, originalKeys, true) {
				return false
			}
		}
	}
	created, err := session.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: user.UserName})
	if err != nil || created == nil || !accessKeyFields(created.AccessKey, name) ||
		aws.ToString(created.AccessKey.AccessKeyId) == aws.ToString(original.AccessKeyId) ||
		aws.ToString(created.AccessKey.SecretAccessKey) == aws.ToString(original.SecretAccessKey) {
		return false
	}
	owned = created.AccessKey
	newSTS := makeSTS(aws.Credentials{AccessKeyID: aws.ToString(owned.AccessKeyId), SecretAccessKey: aws.ToString(owned.SecretAccessKey)})
	newIdentity := func(read context.Context, active bool) bool {
		identity, err := newSTS.GetCallerIdentity(read, &sts.GetCallerIdentityInput{})
		if !active {
			return errorCode(err, "UnrecognizedClientException")
		}
		return err == nil && callerIdentityFields(identity, bundle.Account, aws.ToString(user.UserId), aws.ToString(user.Arn))
	}
	keys := append([]knownKey{{owned, types.StatusTypeActive}}, originalKeys...)
	if !newIdentity(ctx, true) || !preserved(ctx, keys, true) {
		return false
	}
	for _, status := range []types.StatusType{types.StatusTypeInactive, types.StatusTypeActive} {
		_, err = session.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: user.UserName, AccessKeyId: owned.AccessKeyId, Status: status})
		keys[0].status = status
		if err != nil || !newIdentity(ctx, status == types.StatusTypeActive) || !preserved(ctx, keys, true) {
			return false
		}
	}
	_, err = session.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: user.UserName, AccessKeyId: owned.AccessKeyId})
	if err != nil {
		return false
	}
	owned = nil
	return newIdentity(ctx, false) && preserved(ctx, originalKeys, true)
}
