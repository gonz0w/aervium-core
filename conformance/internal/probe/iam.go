// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// RunIAM exercises only the documented public API using an independent SDK.
func RunIAM(ctx context.Context, fixture Fixture) (report Report) {
	b := fixture.bundle
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Endpoint: b.IAMEndpoint, Passed: true}
	add := func(id, name string, passed bool) {
		report.Cases = append(report.Cases, Case{id, name, passed})
		report.Passed = report.Passed && passed
	}
	client, credentials, closeClient := newSuccessClient(fixture)
	defer closeClient()
	config := aws.Config{Region: b.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}
	admin := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(b.IAMEndpoint) })
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		add("IAM-USER-001", "fixture-randomness", false)
		return report
	}
	name := "probe-" + hex.EncodeToString(random[:])
	path := "/probe/" + hex.EncodeToString(random[:]) + "/"
	created, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(name), Path: aws.String(path)})
	add("IAM-USER-001", "create-user-fields", err == nil && created != nil && userFields(created.User, name, path, b.Account))
	if err != nil || created == nil || created.User == nil {
		return report
	}
	userARN := aws.ToString(created.User.Arn)
	userID := aws.ToString(created.User.UserId)
	defer func() {
		// Every run tears down by public list/delete APIs, even after a failed assertion.
		keys, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name)})
		clean := err == nil
		if err == nil {
			for _, k := range keys.AccessKeyMetadata {
				_, e := admin.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String(name), AccessKeyId: k.AccessKeyId})
				clean = clean && e == nil
			}
		}
		policies, err := admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name)})
		clean = clean && err == nil
		if err == nil {
			for _, p := range policies.PolicyNames {
				_, e := admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(p)})
				clean = clean && e == nil
			}
		}
		_, err = admin.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String(name)})
		clean = clean && err == nil
		add("IAM-USER-001", "finalizer-cleanup", clean)
	}()
	got, err := admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(strings.ToUpper(name))})
	add("IAM-ID-001", "case-insensitive-read-stable-id", err == nil && got != nil && sameUserFields(got.User, created.User))
	_, err = admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(strings.ToUpper(name))})
	add("IAM-USER-001", "duplicate-user", errorCode(err, "EntityAlreadyExists") && userPreserved(ctx, admin, created.User))
	beforeUsers, beforeErr := admin.ListUsers(ctx, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
	_, err = admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("bad name")})
	afterUsers, afterErr := admin.ListUsers(ctx, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
	add("IAM-USER-001", "invalid-user-name", errorCode(err, "ValidationError") && beforeErr == nil &&
		userInventoryContains(beforeUsers, created.User) && afterErr == nil && userPageFields(afterUsers, beforeUsers.Users, false))
	_, err = admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name + "-missing")})
	add("IAM-USER-001", "missing-user", errorCode(err, "NoSuchEntity"))
	self, err := admin.GetUser(ctx, &iam.GetUserInput{})
	userCreateBounds := err == nil && self != nil && userFields(self.User, "bootstrap", "/", b.Account) && aws.ToString(self.User.UserId) == b.UserID &&
		checkUserCreateBounds(ctx, admin, []types.User{*self.User, *created.User}, name, b.Account)
	add("IAM-USER-001", "omitted-name-bootstrap", userCreateBounds)
	add("IAM-PAGE-001", "filtered-user-list", checkUserPagination(ctx, admin, created.User, name, path, b.Account) && userCreateBounds)
	_, err = admin.ListUsers(ctx, &iam.ListUsersInput{MaxItems: aws.Int32(0)})
	add("IAM-PAGE-001", "invalid-page-size", errorCode(err, "ValidationError"))
	_, err = admin.ListUsers(ctx, &iam.ListUsersInput{Marker: aws.String("corrupt")})
	add("IAM-PAGE-001", "corrupt-marker", errorCode(err, "ValidationError"))
	emptyKeys := checkEmptyKeys(ctx, admin, name)
	key, err := admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(name)})
	add("IAM-KEY-001", "create-user-key", emptyKeys && err == nil && key != nil && accessKeyFields(key.AccessKey, name))
	if err != nil || key == nil || key.AccessKey == nil {
		return report
	}
	userCredentials := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(key.AccessKey.SecretAccessKey)}
	userConfig := config
	userConfig.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return userCredentials, nil })
	user := iam.NewFromConfig(userConfig, func(o *iam.Options) { o.BaseEndpoint = aws.String(b.IAMEndpoint) })
	userSTS := sts.NewFromConfig(userConfig, func(o *sts.Options) { o.BaseEndpoint = aws.String(b.STSEndpoint) })
	_, err = user.GetUser(ctx, &iam.GetUserInput{})
	add("IAM-POLICY-001", "implicit-deny", errorCode(err, "AccessDenied"))
	caller, err := userSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("STS-IDENTITY-001", "created-user-identity", err == nil && callerIdentityFields(caller, b.Account, userID, userARN))
	readText := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iAm:gEtUsEr","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"` + userARN + `"}}`
	_, err = admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("read"), PolicyDocument: aws.String(readText)})
	add("IAM-USER-001", "put-user-policy", err == nil)
	read, err := user.GetUser(ctx, &iam.GetUserInput{})
	add("IAM-POLICY-001", "exact-resource-allow", err == nil && read != nil && sameUserFields(read.User, created.User))
	selfKeys, selfErr := user.ListAccessKeys(ctx, &iam.ListAccessKeysInput{})
	add("IAM-KEY-001", "omitted-name-list-keys", selfErr == nil && selfKeys != nil && len(selfKeys.AccessKeyMetadata) == 1 && keyMetadataFields(selfKeys.AccessKeyMetadata[0], key.AccessKey) && !selfKeys.IsTruncated && selfKeys.Marker == nil)
	_, selfErr = user.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("escalate"), PolicyDocument: aws.String(readText)})
	add("IAM-POLICY-001", "policy-self-escalation-denied", errorCode(selfErr, "AccessDenied") && userPoliciesPreserved(ctx, admin, name, []knownPolicy{{"read", readText}}))
	_, err = user.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("bootstrap")})
	add("IAM-ISOLATION-001", "other-resource-denied", errorCode(err, "AccessDenied"))
	stored, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("read")})
	add("IAM-USER-001", "encoded-policy-roundtrip", err == nil && userPolicyFields(stored, name, "read", readText))
	_, err = admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("missing")})
	add("IAM-USER-001", "missing-user-policy", errorCode(err, "NoSuchEntity"))
	malformed := strings.Replace(readText, `"Statement":{`, `"Statement":{"Condition":{},`, 1)
	_, err = admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("read"), PolicyDocument: aws.String(malformed)})
	add("IAM-POLICY-002", "malformed-replacement-rejected", errorCode(err, "MalformedPolicyDocument") && userPoliciesPreserved(ctx, admin, name, []knownPolicy{{"read", readText}}))
	read, err = user.GetUser(ctx, &iam.GetUserInput{})
	add("IAM-POLICY-002", "previous-policy-preserved", err == nil && read != nil && sameUserFields(read.User, created.User))
	denyText := `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":["iam:GetUser","sts:GetCallerIdentity"],"Resource":"*"}}`
	_, err = admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("deny"), PolicyDocument: aws.String(denyText)})
	add("IAM-POLICY-001", "put-explicit-deny", err == nil)
	_, err = user.GetUser(ctx, &iam.GetUserInput{})
	add("IAM-POLICY-001", "deny-overrides-allow", errorCode(err, "AccessDenied"))
	caller, err = userSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	requiredUserPolicyInputs := err == nil && callerIdentityFields(caller, b.Account, userID, userARN) && self != nil && self.User != nil &&
		checkRequiredUserPolicyInputs(ctx, admin, user, userSTS, client, credentials, b, []types.User{*self.User, *created.User}, key.AccessKey, []knownPolicy{{"deny", denyText}, {"read", readText}})
	add("STS-IDENTITY-001", "get-caller-bypasses-policy-deny", requiredUserPolicyInputs)
	policies, err := admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name), MaxItems: aws.Int32(1)})
	add("IAM-PAGE-001", "first-policy-page", err == nil && policies != nil && policyPageFields(policies.PolicyNames, policies.Marker, policies.IsTruncated, "deny", true) &&
		checkUserPolicyPagination(ctx, admin, name, []knownPolicy{{"deny", denyText}, {"read", readText}}) && requiredUserPolicyInputs &&
		checkUserPolicyMutationWalk(ctx, admin, userSTS, credentials, b, []types.User{*self.User, *created.User}, key.AccessKey, []knownPolicy{{"deny", denyText}, {"read", readText}}))
	if err == nil && policies != nil && policies.Marker != nil {
		next, e := admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name), Marker: policies.Marker})
		add("IAM-PAGE-001", "last-policy-page", e == nil && next != nil && policyPageFields(next.PolicyNames, next.Marker, next.IsTruncated, "read", false))
		_, e = admin.ListUsers(ctx, &iam.ListUsersInput{Marker: policies.Marker})
		add("IAM-PAGE-001", "wrong-action-marker", errorCode(e, "ValidationError"))
	}
	_, err = admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name + "-missing")})
	add("IAM-USER-001", "list-missing-user-policies", errorCode(err, "NoSuchEntity"))
	_, err = admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("deny")})
	add("IAM-USER-001", "delete-user-policy", err == nil)
	_, err = admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("deny")})
	add("IAM-USER-001", "delete-missing-user-policy", errorCode(err, "NoSuchEntity") &&
		userPreserved(ctx, admin, created.User) &&
		keysPreserved(ctx, admin, name, []knownKey{{key.AccessKey, types.StatusTypeActive}}) &&
		userPoliciesPreserved(ctx, admin, name, []knownPolicy{{"read", readText}}))
	second, err := user.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{})
	userKeyInputs := err == nil && second != nil && accessKeyFields(second.AccessKey, name) && self != nil && self.User != nil &&
		checkRequiredUserKeyInputs(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkOptionalUserKeyTargets(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkAccessKeyInputBounds(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkExistingUserNameBounds(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkUserPolicyNameBounds(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkUserPolicyDocumentInputs(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkUserPolicyQuota(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkUserPolicyCount(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkUserPolicyGrammar(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText) &&
		checkUserArrayAuthorization(ctx, admin, user, client, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, readText)
	add("IAM-KEY-001", "omitted-name-second-key-rotation", userKeyInputs)
	_, err = admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(name)})
	add("IAM-KEY-001", "two-key-limit", errorCode(err, "LimitExceeded") && second != nil && keysPreserved(ctx, admin, name, []knownKey{{key.AccessKey, types.StatusTypeActive}, {second.AccessKey, types.StatusTypeActive}}) && userKeyInputs)
	var firstKey, lastKey *types.AccessKey
	var rotationSTS *sts.Client
	if second != nil && second.AccessKey != nil {
		firstKey, lastKey = key.AccessKey, second.AccessKey
		if aws.ToString(firstKey.AccessKeyId) > aws.ToString(lastKey.AccessKeyId) {
			firstKey, lastKey = lastKey, firstKey
		}
		rotationConfig := userConfig
		rotationConfig.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: aws.ToString(second.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(second.AccessKey.SecretAccessKey)}, nil
		})
		rotationSTS = sts.NewFromConfig(rotationConfig, func(o *sts.Options) { o.BaseEndpoint = aws.String(b.STSEndpoint) })
	}
	keyPage, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name), MaxItems: aws.Int32(1)})
	add("IAM-PAGE-001", "first-key-page", err == nil && keyPageFields(keyPage, firstKey, true) &&
		checkKeyPagination(ctx, admin, user, name, firstKey, lastKey) && userKeyInputs &&
		checkKeyMutationWalk(ctx, admin, user, userSTS, rotationSTS, credentials, b, []types.User{*self.User, *created.User}, []*types.AccessKey{key.AccessKey, second.AccessKey}, []knownPolicy{{"read", readText}}))
	if err == nil && keyPage != nil && keyPage.Marker != nil {
		next, e := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name), Marker: keyPage.Marker})
		add("IAM-PAGE-001", "last-key-page", e == nil && keyPageFields(next, lastKey, false))
	}
	_, err = admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name + "-missing")})
	add("IAM-KEY-001", "list-missing-user-keys", errorCode(err, "NoSuchEntity"))
	_, err = admin.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String(name)})
	add("IAM-USER-001", "delete-conflict", errorCode(err, "DeleteConflict") &&
		userPreserved(ctx, admin, created.User) &&
		second != nil &&
		keysPreserved(ctx, admin, name, []knownKey{{key.AccessKey, types.StatusTypeActive}, {second.AccessKey, types.StatusTypeActive}}) &&
		userPoliciesPreserved(ctx, admin, name, []knownPolicy{{"read", readText}}) && userKeyInputs)
	_, err = user.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{AccessKeyId: key.AccessKey.AccessKeyId, Status: types.StatusTypeInactive})
	add("IAM-KEY-001", "omitted-name-disable-key", err == nil)
	_, err = userSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("IAM-SIGV4-003", "inactive-key-authentication-rejected", errorCode(err, "UnrecognizedClientException"))
	_, err = admin.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(name), AccessKeyId: key.AccessKey.AccessKeyId, Status: types.StatusType("Broken")})
	add("IAM-KEY-001", "invalid-key-status", errorCode(err, "ValidationError") && second != nil && keysPreserved(ctx, admin, name, []knownKey{{key.AccessKey, types.StatusTypeInactive}, {second.AccessKey, types.StatusTypeActive}}))
	_, err = admin.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(name), AccessKeyId: key.AccessKey.AccessKeyId, Status: types.StatusTypeActive})
	add("IAM-KEY-001", "reactivate-key", err == nil)
	read, err = user.GetUser(ctx, &iam.GetUserInput{})
	add("IAM-KEY-001", "reactivated-key-works", err == nil && read != nil && sameUserFields(read.User, created.User))
	_, err = user.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{AccessKeyId: key.AccessKey.AccessKeyId})
	add("IAM-KEY-001", "omitted-name-delete-key", err == nil)
	_, err = userSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("IAM-SIGV4-003", "deleted-key-authentication-rejected", errorCode(err, "UnrecognizedClientException"))
	_, err = admin.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String(name), AccessKeyId: key.AccessKey.AccessKeyId})
	add("IAM-KEY-001", "delete-missing-key", errorCode(err, "NoSuchEntity") && second != nil && keysPreserved(ctx, admin, name, []knownKey{{second.AccessKey, types.StatusTypeActive}}))
	wireParams := url.Values{"Action": {"ListAccessKeys"}, "Version": {"2010-05-08"}, "UserName": {name}}
	data, status, id, ok := signedIAM(ctx, client, credentials, b.IAMEndpoint, b.Region, "POST", wireParams)
	add("IAM-KEY-001", "wire-key-list-does-not-repeat-secret", ok && status == 200 && correlatedIAM(data, id, "ListAccessKeys") && !strings.Contains(string(data), userCredentials.SecretAccessKey) && !strings.Contains(string(data), "SecretAccessKey"))
	wireParams = url.Values{"Action": {"GetUser"}, "Version": {"2010-05-08"}, "UserName": {name}}
	data, status, id, ok = signedIAM(ctx, client, credentials, b.IAMEndpoint, b.Region, "GET", wireParams)
	add("M1-QUERY-001", "signed-iam-get", ok && status == 200 && correlatedIAM(data, id, "GetUser") && strings.Contains(string(data), userID))
	wireParams.Set("UserName", "")
	data, status, id, ok = signedIAM(ctx, client, credentials, b.IAMEndpoint, b.Region, "POST", wireParams)
	add("M1-QUERY-002", "empty-user-field-rejected", ok && status == 400 && queryErrorEnvelope(data, "iam", status, "ValidationError", id))
	wireParams.Set("UserName", name)
	wireParams["UserName"] = []string{name, "bootstrap"}
	data, status, id, ok = signedIAM(ctx, client, credentials, b.IAMEndpoint, b.Region, "POST", wireParams)
	add("M1-QUERY-002", "duplicate-user-field-rejected", ok && status == 400 && queryErrorEnvelope(data, "iam", status, "ValidationError", id))
	wireParams = url.Values{"Action": {"CreateUser"}, "Version": {"2010-05-08"}, "UserName": {name + "-unsupported"}, "Tags.member.1.Key": {"x"}}
	data, status, id, ok = signedIAM(ctx, client, credentials, b.IAMEndpoint, b.Region, "POST", wireParams)
	_, absentErr := admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name + "-unsupported")})
	add("M1-QUERY-002", "unsupported-create-field-rejected", ok && status == 400 && queryErrorEnvelope(data, "iam", status, "ValidationError", id) && errorCode(absentErr, "NoSuchEntity") && userPreserved(ctx, admin, created.User))
	// Delete/recreate through public APIs, checking IDs and loss of old credentials.
	if second != nil && second.AccessKey != nil {
		_, e := admin.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String(name), AccessKeyId: second.AccessKey.AccessKeyId})
		add("IAM-KEY-001", "rotation-key-cleanup", e == nil && checkEmptyKeys(ctx, admin, name))
	}
	_, err = admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("read")})
	add("IAM-USER-001", "last-policy-cleanup", err == nil)
	_, err = admin.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String(name)})
	add("IAM-USER-001", "delete-clean-user", err == nil)
	_, err = admin.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String(name)})
	_, missingErr := admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name)})
	emptyUsers, emptyErr := admin.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1000)})
	add("IAM-USER-001", "delete-missing-user", errorCode(err, "NoSuchEntity") &&
		errorCode(missingErr, "NoSuchEntity") && emptyErr == nil && userPageFields(emptyUsers, nil, false))
	recreated, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(name), Path: aws.String(path)})
	add("IAM-ID-001", "recreate-user-new-id", err == nil && recreated != nil && userFields(recreated.User, name, path, b.Account) && aws.ToString(recreated.User.UserId) != userID && aws.ToString(recreated.User.Arn) == userARN)
	_, err = userSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("IAM-ID-001", "recreate-does-not-revive-key", errorCode(err, "UnrecognizedClientException"))

	return report
}
