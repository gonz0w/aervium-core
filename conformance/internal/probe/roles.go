// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func trustPolicy(arn string) string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + arn + `"}}}`
}
func identityPolicy(action, resource string) string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"` + action + `","Resource":"` + resource + `"}}`
}

// RunRoles uses only independent public clients, never internal Core state.
func RunRoles(ctx context.Context, fixture Fixture) (report Report) {
	b := fixture.bundle
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Endpoint: b.IAMEndpoint, Passed: true}
	add := func(id, name string, passed bool) {
		report.Cases = append(report.Cases, Case{id, name, passed})
		report.Passed = report.Passed && passed
	}
	client, adminCredentials, closeClient := newSuccessClient(fixture)
	defer closeClient()
	makeIAM := func(c aws.Credentials) *iam.Client {
		return iam.NewFromConfig(aws.Config{Region: b.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}, func(o *iam.Options) { o.BaseEndpoint = aws.String(b.IAMEndpoint) })
	}
	makeSTS := func(c aws.Credentials) *sts.Client {
		return sts.NewFromConfig(aws.Config{Region: b.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}, func(o *sts.Options) { o.BaseEndpoint = aws.String(b.STSEndpoint) })
	}
	admin := makeIAM(adminCredentials)
	var salt [6]byte
	if _, err := rand.Read(salt[:]); err != nil {
		add("IAM-ROLE-001", "fixture-randomness", false)
		return
	}
	prefix := "roleprobe-" + hex.EncodeToString(salt[:])
	userName := prefix + "-user"
	roleName := prefix + "-reader"
	otherName := prefix + "-other"
	path := "/probe/" + prefix + "/"
	cleanupUser := func(clean context.Context) bool {
		ok := true
		keys, e := admin.ListAccessKeys(clean, &iam.ListAccessKeysInput{UserName: aws.String(userName)})
		if errorCode(e, "NoSuchEntity") {
			return true
		}
		if e != nil {
			return false
		}
		for _, key := range keys.AccessKeyMetadata {
			_, e = admin.DeleteAccessKey(clean, &iam.DeleteAccessKeyInput{UserName: aws.String(userName), AccessKeyId: key.AccessKeyId})
			ok = ok && e == nil
		}
		policies, e := admin.ListUserPolicies(clean, &iam.ListUserPoliciesInput{UserName: aws.String(userName)})
		if e != nil {
			return false
		}
		for _, n := range policies.PolicyNames {
			_, e = admin.DeleteUserPolicy(clean, &iam.DeleteUserPolicyInput{UserName: aws.String(userName), PolicyName: aws.String(n)})
			ok = ok && e == nil
		}
		_, e = admin.DeleteUser(clean, &iam.DeleteUserInput{UserName: aws.String(userName)})
		return ok && e == nil
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		ok := true
		for _, n := range []string{roleName, otherName} {
			policies, e := admin.ListRolePolicies(clean, &iam.ListRolePoliciesInput{RoleName: aws.String(n)})
			if errorCode(e, "NoSuchEntity") {
				continue
			}
			if e != nil {
				ok = false
				continue
			}
			for _, pn := range policies.PolicyNames {
				_, e = admin.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: aws.String(n), PolicyName: aws.String(pn)})
				ok = ok && e == nil
			}
			_, e = admin.DeleteRole(clean, &iam.DeleteRoleInput{RoleName: aws.String(n)})
			ok = ok && e == nil
		}
		ok = cleanupUser(clean) && ok
		add("IAM-ROLE-001", "public-fixture-cleanup", ok)
	}()
	user, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(userName)})
	add("IAM-ROLE-001", "create-trusted-user", err == nil && user != nil && userFields(user.User, userName, "/", b.Account))
	if err != nil || user == nil || user.User == nil {
		return
	}
	userARN := aws.ToString(user.User.Arn)
	oldUserID := aws.ToString(user.User.UserId)
	key, err := admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(userName)})
	add("IAM-ROLE-001", "create-user-key", err == nil && key != nil && accessKeyFields(key.AccessKey, userName))
	if err != nil || key == nil || key.AccessKey == nil {
		return
	}
	userCred := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(key.AccessKey.SecretAccessKey)}
	userSTS := makeSTS(userCred)
	directTrust := trustPolicy(userARN)
	created, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(roleName), Path: aws.String(path), Description: aws.String("independent role probe"), MaxSessionDuration: aws.Int32(7200), AssumeRolePolicyDocument: aws.String(directTrust)})
	add("IAM-ROLE-001", "create-modeled-role", err == nil && created != nil && created.Role != nil)
	if err != nil || created == nil || created.Role == nil {
		return
	}
	role := created.Role
	roleARN := aws.ToString(role.Arn)
	roleID := aws.ToString(role.RoleId)
	add("IAM-ROLE-001", "role-fields-and-encoded-trust", roleFields(role, roleName, path, b.Account, directTrust, 7200, aws.String("independent role probe")))
	got, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(strings.ToUpper(roleName))})
	add("IAM-ID-001", "case-insensitive-role-stable-id", err == nil && got != nil && sameRoleFields(got.Role, role))
	_, err = admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(roleName), AssumeRolePolicyDocument: aws.String(directTrust)})
	add("IAM-ROLE-001", "duplicate-role", errorCode(err, "EntityAlreadyExists") && rolePreserved(ctx, admin, role, directTrust))
	_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(prefix + "-missing")})
	add("IAM-ROLE-001", "missing-role", errorCode(err, "NoSuchEntity"))
	beforeRoles, beforeErr := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
	_, err = admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("bad name"), AssumeRolePolicyDocument: aws.String(directTrust)})
	afterRoles, afterErr := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
	add("IAM-ROLE-001", "invalid-role-name", errorCode(err, "ValidationError") && beforeErr == nil &&
		roleInventoryContains(beforeRoles, role) && afterErr == nil && rolePageFields(afterRoles, beforeRoles.Roles))
	for _, tc := range []struct{ name, trust string }{{"wildcard-trust", trustPolicy("*")}, {"cross-account-trust", trustPolicy("arn:aws:iam::999999999999:user/foreign")}, {"unknown-user-trust", trustPolicy("arn:aws:iam::" + b.Account + ":user/absent")}, {"service-trust", strings.Replace(directTrust, `"AWS"`, `"Service"`, 1)}} {
		_, err = admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(otherName), AssumeRolePolicyDocument: aws.String(tc.trust)})
		_, absentErr := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(otherName)})
		add("STS-TRUST-001", tc.name+"-rejected", errorCode(err, "MalformedPolicyDocument") && errorCode(absentErr, "NoSuchEntity") && rolePreserved(ctx, admin, role, directTrust))
	}
	other, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(otherName), Path: aws.String(path), Description: aws.String(""), MaxSessionDuration: aws.Int32(3600), AssumeRolePolicyDocument: aws.String(trustPolicy(b.ARN))})
	boundaryFields := err == nil && other != nil && roleFields(other.Role, otherName, path, b.Account, trustPolicy(b.ARN), 3600, aws.String("")) &&
		checkRoleBoundaries(ctx, admin, userSTS, makeSTS, []iamtypes.Role{*other.Role, *role}, prefix+"-bounds", b.Account, directTrust) &&
		checkRequiredRoleInputs(ctx, admin, client, adminCredentials, userCred, b, []iamtypes.Role{*other.Role, *role}, prefix+"-required", directTrust) &&
		checkRoleCreateBounds(ctx, admin, []iamtypes.Role{*other.Role, *role}, prefix, b.Account, directTrust)
	add("IAM-ROLE-001", "default-role-fields", boundaryFields)
	page, err := admin.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1)})
	add("IAM-PAGE-001", "first-role-page", err == nil && page != nil && len(page.Roles) == 1 && other != nil && sameRoleFields(&page.Roles[0], other.Role) && page.IsTruncated && aws.ToString(page.Marker) != "" &&
		checkRolePagination(ctx, admin, []iamtypes.Role{*other.Role, *role}, prefix, path, b.Account, trustPolicy(b.ARN)) && boundaryFields)
	if err == nil && page != nil && page.Marker != nil {
		last, e := admin.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), Marker: page.Marker})
		add("IAM-PAGE-001", "last-role-page", e == nil && last != nil && len(last.Roles) == 1 && sameRoleFields(&last.Roles[0], role) && !last.IsTruncated && last.Marker == nil)
		_, e = admin.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String("/wrong/"), Marker: page.Marker})
		add("IAM-PAGE-001", "wrong-role-filter-marker", errorCode(e, "ValidationError"))
	}
	_, err = admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(0)})
	add("IAM-PAGE-001", "role-page-bounds", errorCode(err, "ValidationError"))
	_, err = admin.ListRoles(ctx, &iam.ListRolesInput{Marker: aws.String("corrupt")})
	add("IAM-PAGE-001", "corrupt-role-marker", errorCode(err, "ValidationError"))
	sessionName := "reader-session"
	assumeInput := &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String(sessionName)}
	assumeKnownRole := func(sdk *sts.Client, input *sts.AssumeRoleInput) (*sts.AssumeRoleOutput, error, bool) {
		duration := int32(3600)
		if input.DurationSeconds != nil {
			duration = *input.DurationSeconds
		}
		started := time.Now()
		out, e := sdk.AssumeRole(ctx, input)
		finished := time.Now()
		return out, e, e == nil && sessionFields(out, b.Account, roleName, roleID, aws.ToString(input.RoleSessionName), duration, started, finished)
	}
	first, err, firstFields := assumeKnownRole(userSTS, assumeInput)
	add("STS-TRUST-001", "direct-user-trust-without-identity-allow", firstFields)
	if err != nil || first == nil || first.Credentials == nil || first.AssumedRoleUser == nil {
		return
	}
	sessionCred := func(out *sts.AssumeRoleOutput) aws.Credentials {
		return aws.Credentials{AccessKeyID: aws.ToString(out.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(out.Credentials.SecretAccessKey), SessionToken: aws.ToString(out.Credentials.SessionToken)}
	}
	firstCred := sessionCred(first)
	sessionSTS := makeSTS(firstCred)
	sessionIAM := makeIAM(firstCred)
	add("STS-SESSION-001", "modeled-session-credentials", firstFields && boundaryFields)
	identity, err := sessionSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	sessionID := roleID + ":" + sessionName
	sessionARN := "arn:aws:sts::" + b.Account + ":assumed-role/" + roleName + "/" + sessionName
	add("STS-IDENTITY-001", "issued-session-identity", err == nil && callerIdentityFields(identity, b.Account, sessionID, sessionARN))
	second, _, secondFields := assumeKnownRole(userSTS, assumeInput)
	add("STS-SESSION-001", "repeated-name-distinct-credentials", secondFields && distinctSessionCredentials(second, first))
	for _, tc := range []struct{ name, token string }{{"missing-token", ""}, {"wrong-token", "synthetic-invalid-token"}} {
		c := firstCred
		c.SessionToken = tc.token
		_, e := makeSTS(c).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		add("IAM-SIGV4-003", tc.name+"-rejected", errorCode(e, "UnrecognizedClientException"))
	}
	if second != nil && second.Credentials != nil {
		c := firstCred
		c.SessionToken = aws.ToString(second.Credentials.SessionToken)
		_, e := makeSTS(c).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		add("IAM-SIGV4-003", "foreign-session-token-rejected", errorCode(e, "UnrecognizedClientException"))
	}
	_, err = sessionIAM.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(roleName)})
	add("IAM-POLICY-001", "session-implicit-deny", errorCode(err, "AccessDenied"))
	read := identityPolicy("iam:GetRole", roleARN)
	for _, n := range []string{"read", "second"} {
		_, err = admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String(n), PolicyDocument: aws.String(read)})
		add("IAM-ROLE-001", "put-role-policy-"+n, err == nil)
	}
	got, err = sessionIAM.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(roleName)})
	roleInputChecks := err == nil && got != nil && sameRoleFields(got.Role, role) && other != nil && other.Role != nil &&
		checkRequiredRolePolicyInputs(ctx, admin, sessionIAM, client, adminCredentials, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}) &&
		checkRoleNameBounds(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}) &&
		checkRolePolicyNameBounds(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}) &&
		checkRolePolicyDocumentInputs(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}) &&
		checkRolePolicyCount(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}) &&
		checkRolePolicyGrammar(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}) &&
		checkRoleArrayAuthorization(ctx, admin, sessionIAM, sessionSTS, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, sessionName) &&
		checkCreateRoleTrustDocuments(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, directTrust) &&
		checkUpdateTrustDocuments(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, directTrust) &&
		checkCreateTrustGrammar(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, directTrust) &&
		checkUpdateTrustGrammar(ctx, admin, sessionIAM, client, adminCredentials, firstCred, b, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, directTrust) &&
		checkTrustArrayAuthorization(ctx, admin, sessionIAM, userSTS, client, makeIAM, makeSTS, userCred, firstCred, b, *user.User, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, directTrust) &&
		checkSessionInputBoundaries(ctx, admin, sessionIAM, userSTS, sessionSTS, makeIAM, makeSTS, client, userCred, firstCred, b, *user.User, key.AccessKey, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, sessionName)
	add("STS-SESSION-001", "session-current-policy-allow", roleInputChecks)
	rolePolicy, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String("read")})
	add("IAM-ROLE-001", "encoded-role-policy-roundtrip", err == nil && rolePolicyFields(rolePolicy, roleName, "read", read) && roleInputChecks)
	policies, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(roleName), MaxItems: aws.Int32(1)})
	add("IAM-PAGE-001", "first-role-policy-page", err == nil && policies != nil && policyPageFields(policies.PolicyNames, policies.Marker, policies.IsTruncated, "read", true) &&
		checkRolePolicyPagination(ctx, admin, roleName, otherName, []knownPolicy{{"read", read}, {"second", read}}) && roleInputChecks &&
		checkRolePolicyMutationWalk(ctx, admin, sessionIAM, userSTS, sessionSTS, b, *user.User, key.AccessKey, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, sessionName))
	if policies != nil && policies.Marker != nil {
		last, e := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(roleName), Marker: policies.Marker})
		add("IAM-PAGE-001", "last-role-policy-page", e == nil && last != nil && policyPageFields(last.PolicyNames, last.Marker, last.IsTruncated, "second", false))
		_, e = admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(otherName), Marker: policies.Marker})
		add("IAM-PAGE-001", "wrong-target-role-policy-marker", errorCode(e, "ValidationError"))
	}
	_, err = admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String("read"), PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:*","Resource":"*","Condition":{}}}`)})
	add("IAM-POLICY-002", "unsupported-role-policy-rejected", errorCode(err, "MalformedPolicyDocument") && rolePoliciesPreserved(ctx, admin, roleName, []knownPolicy{{"read", read}, {"second", read}}))
	got, err = sessionIAM.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(roleName)})
	add("IAM-POLICY-002", "failed-role-policy-preserved", err == nil && got != nil && sameRoleFields(got.Role, role))
	deny := strings.Replace(read, `"Allow"`, `"Deny"`, 1)
	_, err = admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String("deny"), PolicyDocument: aws.String(deny)})
	add("IAM-ROLE-001", "put-explicit-role-deny", err == nil)
	_, err = sessionIAM.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(roleName)})
	add("STS-SESSION-001", "live-role-deny-overrides-allow", errorCode(err, "AccessDenied"))
	identity, err = sessionSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("STS-IDENTITY-001", "session-identity-bypasses-action-deny", err == nil && callerIdentityFields(identity, b.Account, sessionID, sessionARN))
	_, err = admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String("deny")})
	add("IAM-ROLE-001", "delete-role-policy", err == nil)
	got, err = sessionIAM.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(roleName)})
	add("STS-SESSION-001", "removed-deny-affects-live-session", err == nil && got != nil && sameRoleFields(got.Role, role))
	_, err = sessionSTS.AssumeRole(ctx, assumeInput)
	add("STS-SESSION-001", "role-chaining-rejected", errorCode(err, "AccessDenied"))
	_, err = sessionIAM.GetUser(ctx, &iam.GetUserInput{})
	add("STS-SESSION-001", "session-omitted-getuser-rejected", errorCode(err, "ValidationError"))
	sessionKeyTargets := other != nil && other.Role != nil &&
		checkSessionKeyTargets(ctx, admin, sessionIAM, userSTS, sessionSTS, makeSTS, client, firstCred, b,
			user.User, key.AccessKey, []iamtypes.Role{*other.Role, *role}, []knownPolicy{{"read", read}, {"second", read}}, sessionID, sessionARN)
	_, err = sessionIAM.ListAccessKeys(ctx, &iam.ListAccessKeysInput{})
	add("STS-SESSION-001", "session-omitted-key-user-rejected", errorCode(err, "ValidationError") && sessionKeyTargets)
	_, err = admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String("user-read"), PolicyDocument: aws.String(identityPolicy("iam:GetUser", userARN))})
	add("IAM-ROLE-001", "role-user-resource-policy", err == nil)
	explicitUser, err := sessionIAM.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(userName)})
	add("STS-SESSION-001", "explicit-user-role-operation", err == nil && explicitUser != nil && sameUserFields(explicitUser.User, user.User) && sessionKeyTargets)
	_, err = admin.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(userName), AccessKeyId: key.AccessKey.AccessKeyId, Status: iamtypes.StatusTypeInactive})
	add("STS-SESSION-001", "deactivate-source-user-key", err == nil)
	_, err = userSTS.AssumeRole(ctx, assumeInput)
	add("STS-SESSION-001", "inactive-source-cannot-assume", errorCode(err, "UnrecognizedClientException"))
	identity, err = sessionSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("STS-SESSION-001", "source-deactivation-keeps-issued-session", err == nil && callerIdentityFields(identity, b.Account, sessionID, sessionARN))
	_, err = admin.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(userName), AccessKeyId: key.AccessKey.AccessKeyId, Status: iamtypes.StatusTypeActive})
	add("STS-SESSION-001", "reactivate-source-user-key", err == nil)
	for _, duration := range []int32{899, 7201, 43201} {
		_, e := userSTS.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String("bounds"), DurationSeconds: aws.Int32(duration)})
		add("STS-SESSION-001", "invalid-duration-"+strconv.Itoa(int(duration)), errorCode(e, "ValidationError"))
	}
	for _, duration := range []int32{900, 7200} {
		_, _, fields := assumeKnownRole(userSTS, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String("bounds"), DurationSeconds: aws.Int32(duration)})
		add("STS-SESSION-001", "valid-duration", fields)
	}
	rootTrust := trustPolicy("arn:aws:iam::" + b.Account + ":root")
	_, err = admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String(roleName), PolicyDocument: aws.String(rootTrust)})
	add("IAM-ROLE-001", "replace-trust-with-root", err == nil)
	_, err = userSTS.AssumeRole(ctx, assumeInput)
	add("STS-TRUST-001", "root-trust-needs-identity-allow", errorCode(err, "AccessDenied"))
	_, err = admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(userName), PolicyName: aws.String("assume"), PolicyDocument: aws.String(identityPolicy("sts:AssumeRole", roleARN))})
	add("STS-TRUST-001", "grant-root-delegation-permission", err == nil)
	_, _, rootFields := assumeKnownRole(userSTS, assumeInput)
	add("STS-TRUST-001", "root-trust-with-identity-allow", rootFields)
	_, err = admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String(roleName), PolicyDocument: aws.String(directTrust)})
	add("IAM-ROLE-001", "replace-direct-trust", err == nil)
	_, err = admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(userName), PolicyName: aws.String("deny"), PolicyDocument: aws.String(strings.Replace(identityPolicy("sts:AssumeRole", roleARN), `"Allow"`, `"Deny"`, 1))})
	add("STS-TRUST-001", "install-user-assume-deny", err == nil)
	_, err = userSTS.AssumeRole(ctx, assumeInput)
	add("STS-TRUST-001", "identity-deny-overrides-direct-trust", errorCode(err, "AccessDenied"))
	_, err = admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(userName), PolicyName: aws.String("deny")})
	add("STS-TRUST-001", "remove-user-assume-deny", err == nil)
	_, err = admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String(roleName), PolicyDocument: aws.String(strings.Replace(directTrust, `"Allow"`, `"Deny"`, 1))})
	add("STS-TRUST-001", "install-trust-deny", err == nil)
	_, err = userSTS.AssumeRole(ctx, assumeInput)
	add("STS-TRUST-001", "trust-deny-overrides-identity-allow", errorCode(err, "AccessDenied"))
	conditional := strings.Replace(directTrust, `"Principal":`, `"Condition":{"StringEquals":{"sts:ExternalId":"tenant-one"}},"Principal":`, 1)
	_, err = admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String(roleName), PolicyDocument: aws.String(conditional)})
	add("STS-TRUST-001", "install-external-id-condition", err == nil)
	_, err = userSTS.AssumeRole(ctx, assumeInput)
	add("STS-TRUST-001", "missing-external-id-denied", errorCode(err, "AccessDenied"))
	_, err = userSTS.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String(sessionName), ExternalId: aws.String("wrong")})
	add("STS-TRUST-001", "wrong-external-id-denied", errorCode(err, "AccessDenied"))
	_, _, externalFields := assumeKnownRole(userSTS, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String(sessionName), ExternalId: aws.String("tenant-one")})
	add("STS-TRUST-001", "matching-external-id-allowed", externalFields)
	_, err = admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String(roleName), PolicyDocument: aws.String(trustPolicy("*"))})
	add("IAM-POLICY-002", "invalid-trust-replacement-rejected", errorCode(err, "MalformedPolicyDocument") && rolePreserved(ctx, admin, role, conditional))
	_, _, preservedFields := assumeKnownRole(userSTS, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String(sessionName), ExternalId: aws.String("tenant-one")})
	add("IAM-POLICY-002", "failed-trust-replacement-preserved", preservedFields)
	// Raw independent signer proves the envelope and rejected unsupported security inputs.
	for _, tc := range []struct{ field, value string }{{"Policy", identityPolicy("iam:*", "*")}, {"SerialNumber", "mfa"}, {"Tags.member.1.Key", "tag"}, {"SourceIdentity", "source"}} {
		data, status, id, ok := signedQuery(ctx, client, userCred, b.STSEndpoint, b.Region, "sts", "POST", url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {roleARN}, "RoleSessionName": {sessionName}, tc.field: {tc.value}})
		add("M1-QUERY-002", "unsupported-session-field-"+tc.field, ok && status == 400 && queryErrorEnvelope(data, "sts", status, "ValidationError", id))
	}
	iamData, iamStatus, iamID, iamOK := signedIAM(ctx, client, userCred, b.IAMEndpoint, b.Region, "POST", url.Values{"Action": {"AssumeRole"}, "Version": {"2010-05-08"}, "RoleArn": {roleARN}, "RoleSessionName": {sessionName}})
	add("M1-QUERY-002", "iam-listener-rejects-sts-action", iamOK && iamStatus == 400 && queryErrorEnvelope(iamData, "iam", iamStatus, "InvalidAction", iamID))
	data, status, id, ok := signedIAM(ctx, client, adminCredentials, b.IAMEndpoint, b.Region, "GET", url.Values{"Action": {"GetRole"}, "Version": {"2010-05-08"}, "RoleName": {roleName}})
	add("M1-QUERY-001", "raw-role-get-namespace-and-id", ok && status == 200 && correlatedIAM(data, id, "GetRole") && strings.Contains(string(data), roleID) && !strings.Contains(string(data), firstCred.SecretAccessKey) && !strings.Contains(string(data), firstCred.SessionToken) &&
		checkRawQueryTransports(ctx, admin, client, adminCredentials, b, prefix))
	_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(roleName)})
	add("IAM-ROLE-001", "role-delete-conflict", errorCode(err, "DeleteConflict") &&
		rolePreserved(ctx, admin, role, conditional) &&
		rolePoliciesPreserved(ctx, admin, roleName, []knownPolicy{{"read", read}, {"second", read}, {"user-read", identityPolicy("iam:GetUser", userARN)}}))
	add("IAM-ID-001", "delete-trusted-user", cleanupUser(ctx))
	recreated, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(userName)})
	add("IAM-ID-001", "recreate-trusted-user-new-id", err == nil && recreated != nil && userFields(recreated.User, userName, "/", b.Account) && aws.ToString(recreated.User.UserId) != oldUserID && aws.ToString(recreated.User.Arn) == userARN)
	newKey, err := admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(userName)})
	add("IAM-ID-001", "recreated-user-key", err == nil && newKey != nil && accessKeyFields(newKey.AccessKey, userName))
	if err == nil && newKey != nil && newKey.AccessKey != nil {
		newSTS := makeSTS(aws.Credentials{AccessKeyID: aws.ToString(newKey.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(newKey.AccessKey.SecretAccessKey)})
		input := &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String(sessionName), ExternalId: aws.String("tenant-one")}
		_, e := newSTS.AssumeRole(ctx, input)
		add("IAM-ID-001", "recreated-user-cannot-inherit-trust", errorCode(e, "AccessDenied"))
		_, e = admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String(roleName), PolicyDocument: aws.String(conditional)})
		add("IAM-ID-001", "rebind-trust-to-new-user", e == nil)
		_, _, reboundFields := assumeKnownRole(newSTS, input)
		add("IAM-ID-001", "explicit-rebound-trust-works", reboundFields)
	}
	for _, n := range []string{"read", "second", "user-read"} {
		_, err = admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String(n)})
		add("IAM-ROLE-001", "role-policy-cleanup-"+n, err == nil)
	}
	_, err = admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String("read")})
	add("IAM-ROLE-001", "missing-role-policy", errorCode(err, "NoSuchEntity"))
	_, err = admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String("read")})
	add("IAM-ROLE-001", "delete-missing-role-policy", errorCode(err, "NoSuchEntity") &&
		rolePreserved(ctx, admin, role, conditional) && rolePoliciesPreserved(ctx, admin, roleName, nil))
	_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(roleName)})
	add("IAM-ROLE-001", "delete-clean-role", err == nil)
	_, err = sessionSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("STS-SESSION-001", "deleted-role-invalidates-session", errorCode(err, "UnrecognizedClientException"))
	newRole, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(roleName), Path: aws.String(path), AssumeRolePolicyDocument: aws.String(trustPolicy(b.ARN))})
	add("IAM-ID-001", "recreated-role-new-id", err == nil && newRole != nil && roleFields(newRole.Role, roleName, path, b.Account, trustPolicy(b.ARN), 3600, nil) && aws.ToString(newRole.Role.RoleId) != roleID && aws.ToString(newRole.Role.Arn) == roleARN)
	_, err = sessionSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("IAM-ID-001", "recreated-role-does-not-revive-session", errorCode(err, "UnrecognizedClientException"))
	_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(otherName)})
	add("IAM-ROLE-001", "delete-other-role", err == nil)
	_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(otherName)})
	_, missingErr := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(otherName)})
	remainingRoles, remainingErr := admin.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1000)})
	add("IAM-ROLE-001", "delete-missing-role", errorCode(err, "NoSuchEntity") && errorCode(missingErr, "NoSuchEntity") &&
		remainingErr == nil && newRole != nil && newRole.Role != nil && rolePageFields(remainingRoles, []iamtypes.Role{*newRole.Role}))
	return
}

// The approved M1 model contract retains this field and omits newer optional fields.
func legacyPackedPolicySizeIsZero(out *sts.AssumeRoleOutput) bool {
	//lint:ignore SA1019 M1 explicitly tests the approved legacy wire field.
	return out.PackedPolicySize != nil && aws.ToInt32(out.PackedPolicySize) == 0
}
