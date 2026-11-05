// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// RunRecovery is operator-only failure injection through documented TLS/public
// clients. It never imports Core, bypasses authorization or contacts AWS.
func RunRecovery(ctx context.Context, server string) (report Report) {
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Passed: true}
	add := func(name string, ok bool) {
		report.Cases = append(report.Cases, Case{"IAM-ATOMIC-001", name, ok})
		report.Passed = report.Passed && ok
	}
	info, err := os.Stat(server)
	if !filepath.IsAbs(server) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		add("reviewed-executable-input", false)
		return
	}
	root, err := os.MkdirTemp("", "aervium-recovery-")
	if err != nil {
		add("protected-operator-root", false)
		return
	}
	defer func() { add("operator-root-cleanup", os.RemoveAll(root) == nil) }()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		add("protected-operator-root", false)
		return
	}
	root = resolved
	process, err := startOperatorProcess(ctx, server, root, "000000000001", nil)
	add("fixture-start", err == nil)
	if err != nil {
		return
	}
	defer func() {
		add("process-stop", process.stop(false))
		_, e := os.Lstat(filepath.Dir(process.path))
		add("fixture-removal", os.IsNotExist(e))
	}()
	c := clientsForOperator(process.fixture)
	defer c.close()
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		add("public-object-cleanup", cleanupRecovery(clean, c))
	}()
	f := process.fixture
	identity, err := c.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("bootstrap-positive-control", err == nil && identity != nil && aws.ToString(identity.UserId) == f.bundle.UserID)
	user, err := c.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("recovery-user")})
	add("seed-user", err == nil && user != nil && user.User != nil)
	if err != nil || user == nil || user.User == nil {
		return
	}
	userARN := aws.ToString(user.User.Arn)
	key, err := c.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("recovery-user")})
	add("seed-user-key", err == nil && key != nil && key.AccessKey != nil)
	if err != nil || key == nil || key.AccessKey == nil {
		return
	}
	userCred := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(key.AccessKey.SecretAccessKey)}
	userAllow := identityPolicy("iam:GetUser", userARN)
	_, err = c.iam.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("recovery-user"), PolicyName: aws.String("read"), PolicyDocument: aws.String(userAllow)})
	add("seed-user-policy", err == nil)
	_, err = c.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("recovery-key-user")})
	add("seed-key-user", err == nil)
	role, err := c.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("recovery-role"), AssumeRolePolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
	add("seed-role", err == nil && role != nil && role.Role != nil)
	if err != nil || role == nil || role.Role == nil {
		return
	}
	roleARN := aws.ToString(role.Role.Arn)
	roleAllow := identityPolicy("iam:GetRole", roleARN)
	_, err = c.iam.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("recovery-role"), PolicyName: aws.String("read"), PolicyDocument: aws.String(roleAllow)})
	add("seed-role-policy", err == nil)
	session, err := c.sts.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String("recovery-session")})
	add("seed-session", err == nil && session != nil && session.Credentials != nil)
	if err != nil || session == nil || session.Credentials == nil {
		return
	}
	sessionCred := aws.Credentials{AccessKeyID: aws.ToString(session.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(session.Credentials.SecretAccessKey), SessionToken: aws.ToString(session.Credentials.SessionToken)}
	_, err = c.iamFor(userCred).GetUser(ctx, &iam.GetUserInput{})
	add("user-policy-positive-control", err == nil)
	_, err = c.iamFor(sessionCred).GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-role")})
	add("role-policy-positive-control", err == nil)
	probePrecommit(ctx, f, c, userARN, userAllow, roleAllow, add)
	probePostcommit(ctx, f, c, userCred, sessionCred, userAllow, roleAllow, roleARN, add)
	probeLostKey(ctx, f, c, add)
	return
}

func probePrecommit(ctx context.Context, f Fixture, c operatorClients, userARN, userAllow, roleAllow string, add func(string, bool)) {
	_, err := c.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("recovery-pre-delete-user")})
	add("seed-pre-delete-user", err == nil)
	_, err = c.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("recovery-pre-delete-role"), AssumeRolePolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
	add("seed-pre-delete-role", err == nil)
	cases := []struct {
		action string
		params url.Values
		verify func() bool
	}{
		{"CreateUser", url.Values{"UserName": {"recovery-pre-user"}}, func() bool {
			_, e := c.iam.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("recovery-pre-user")})
			return errorCode(e, "NoSuchEntity")
		}},
		{"CreateRole", url.Values{"RoleName": {"recovery-pre-role"}, "AssumeRolePolicyDocument": {trustPolicy(f.bundle.ARN)}}, func() bool {
			_, e := c.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-pre-role")})
			return errorCode(e, "NoSuchEntity")
		}},
		{"CreateAccessKey", url.Values{"UserName": {"recovery-key-user"}}, func() bool {
			out, e := c.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String("recovery-key-user")})
			return e == nil && out != nil && len(out.AccessKeyMetadata) == 0
		}},
		{"PutUserPolicy", url.Values{"UserName": {"recovery-user"}, "PolicyName": {"read"}, "PolicyDocument": {strings.Replace(userAllow, `"Allow"`, `"Deny"`, 1)}}, func() bool {
			out, e := c.iam.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String("recovery-user"), PolicyName: aws.String("read")})
			return e == nil && out != nil && encodedEquals(out.PolicyDocument, userAllow)
		}},
		{"PutRolePolicy", url.Values{"RoleName": {"recovery-role"}, "PolicyName": {"read"}, "PolicyDocument": {strings.Replace(roleAllow, `"Allow"`, `"Deny"`, 1)}}, func() bool {
			out, e := c.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String("recovery-role"), PolicyName: aws.String("read")})
			return e == nil && out != nil && encodedEquals(out.PolicyDocument, roleAllow)
		}},
		{"UpdateAssumeRolePolicy", url.Values{"RoleName": {"recovery-role"}, "PolicyDocument": {trustPolicy(userARN)}}, func() bool {
			out, e := c.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-role")})
			return e == nil && out != nil && out.Role != nil && encodedEquals(out.Role.AssumeRolePolicyDocument, trustPolicy(f.bundle.ARN))
		}},
		{"DeleteUser", url.Values{"UserName": {"recovery-pre-delete-user"}}, func() bool {
			out, e := c.iam.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("recovery-pre-delete-user")})
			return e == nil && out != nil && out.User != nil
		}},
		{"DeleteRole", url.Values{"RoleName": {"recovery-pre-delete-role"}}, func() bool {
			out, e := c.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-pre-delete-role")})
			return e == nil && out != nil && out.Role != nil
		}},
	}
	for _, test := range cases {
		test.params.Set("Action", test.action)
		test.params.Set("Version", "2010-05-08")
		add("precommit-"+test.action+"-truncated-wire-rejected", truncatedPost(ctx, f, c.bootstrap, test.params))
		add("precommit-"+test.action+"-public-state-preserved", test.verify())
	}
}

func encodedEquals(value *string, want string) bool {
	text, err := url.QueryUnescape(aws.ToString(value))
	return err == nil && text == want
}

func probePostcommit(ctx context.Context, f Fixture, c operatorClients, userCred, sessionCred aws.Credentials, userAllow, roleAllow, roleARN string, add func(string, bool)) {
	observed, ok := withholdMutation(ctx, f, "CreateUser", func(s *iam.Client) error {
		out, e := s.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("recovery-post-user")})
		if out != nil {
			add("postcommit-create-user-response-hidden", false)
		}
		return e
	})
	add("postcommit-CreateUser-withheld-once", ok)
	user, err := c.iam.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("recovery-post-user")})
	add("postcommit-CreateUser-reconciled", err == nil && user != nil && user.User != nil && observed.userID != "" && aws.ToString(user.User.UserId) == observed.userID)
	_, err = c.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("recovery-post-user")})
	add("postcommit-CreateUser-retry-is-duplicate", errorCode(err, "EntityAlreadyExists"))
	observed, ok = withholdMutation(ctx, f, "CreateRole", func(s *iam.Client) error {
		_, e := s.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("recovery-post-role"), AssumeRolePolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
		return e
	})
	add("postcommit-CreateRole-withheld-once", ok)
	role, err := c.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-post-role")})
	add("postcommit-CreateRole-reconciled", err == nil && role != nil && role.Role != nil && observed.roleID != "" && aws.ToString(role.Role.RoleId) == observed.roleID)
	_, err = c.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("recovery-post-role"), AssumeRolePolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
	add("postcommit-CreateRole-retry-is-duplicate", errorCode(err, "EntityAlreadyExists"))
	userDeny := strings.Replace(userAllow, `"Allow"`, `"Deny"`, 1)
	_, ok = withholdMutation(ctx, f, "PutUserPolicy", func(s *iam.Client) error {
		_, e := s.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("recovery-user"), PolicyName: aws.String("read"), PolicyDocument: aws.String(userDeny)})
		return e
	})
	add("postcommit-PutUserPolicy-withheld-once", ok)
	policy, err := c.iam.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String("recovery-user"), PolicyName: aws.String("read")})
	add("postcommit-PutUserPolicy-reconciled", err == nil && policy != nil && encodedEquals(policy.PolicyDocument, userDeny))
	_, err = c.iamFor(userCred).GetUser(ctx, &iam.GetUserInput{})
	add("postcommit-PutUserPolicy-deny-observed", errorCode(err, "AccessDenied"))
	_, err = c.iam.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("recovery-user"), PolicyName: aws.String("read"), PolicyDocument: aws.String(userAllow)})
	add("postcommit-PutUserPolicy-restored", err == nil)
	_, err = c.iamFor(userCred).GetUser(ctx, &iam.GetUserInput{})
	add("postcommit-PutUserPolicy-positive-control", err == nil)
	roleDeny := strings.Replace(roleAllow, `"Allow"`, `"Deny"`, 1)
	_, ok = withholdMutation(ctx, f, "PutRolePolicy", func(s *iam.Client) error {
		_, e := s.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("recovery-role"), PolicyName: aws.String("read"), PolicyDocument: aws.String(roleDeny)})
		return e
	})
	add("postcommit-PutRolePolicy-withheld-once", ok)
	rolePolicy, err := c.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String("recovery-role"), PolicyName: aws.String("read")})
	add("postcommit-PutRolePolicy-reconciled", err == nil && rolePolicy != nil && encodedEquals(rolePolicy.PolicyDocument, roleDeny))
	_, err = c.iamFor(sessionCred).GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-role")})
	add("postcommit-PutRolePolicy-deny-observed", errorCode(err, "AccessDenied"))
	_, err = c.iam.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("recovery-role"), PolicyName: aws.String("read"), PolicyDocument: aws.String(roleAllow)})
	add("postcommit-PutRolePolicy-restored", err == nil)
	_, err = c.iamFor(sessionCred).GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-role")})
	add("postcommit-PutRolePolicy-positive-control", err == nil)
	trustDeny := strings.Replace(trustPolicy(f.bundle.ARN), `"Allow"`, `"Deny"`, 1)
	_, ok = withholdMutation(ctx, f, "UpdateAssumeRolePolicy", func(s *iam.Client) error {
		_, e := s.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String("recovery-role"), PolicyDocument: aws.String(trustDeny)})
		return e
	})
	add("postcommit-UpdateAssumeRolePolicy-withheld-once", ok)
	role, err = c.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("recovery-role")})
	add("postcommit-UpdateAssumeRolePolicy-reconciled", err == nil && role != nil && role.Role != nil && encodedEquals(role.Role.AssumeRolePolicyDocument, trustDeny))
	_, err = c.sts.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String("denied-trust")})
	add("postcommit-UpdateAssumeRolePolicy-deny-observed", errorCode(err, "AccessDenied"))
	_, err = c.iam.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String("recovery-role"), PolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
	add("postcommit-UpdateAssumeRolePolicy-restored", err == nil)
	_, err = c.sts.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String("restored-trust")})
	add("postcommit-UpdateAssumeRolePolicy-positive-control", err == nil)
	for _, kind := range []string{"User", "Role"} {
		name := "recovery-post-delete-" + strings.ToLower(kind)
		oldID := ""
		if kind == "User" {
			u, e := c.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(name)})
			add("seed-post-delete-User", e == nil && u != nil && u.User != nil)
			if e != nil || u == nil || u.User == nil {
				continue
			}
			oldID = aws.ToString(u.User.UserId)
		} else {
			r, e := c.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
			add("seed-post-delete-Role", e == nil && r != nil && r.Role != nil)
			if e != nil || r == nil || r.Role == nil {
				continue
			}
			oldID = aws.ToString(r.Role.RoleId)
		}
		_, ok = withholdMutation(ctx, f, "Delete"+kind, func(s *iam.Client) error {
			if kind == "User" {
				_, e := s.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String(name)})
				return e
			}
			_, e := s.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(name)})
			return e
		})
		add("postcommit-Delete"+kind+"-withheld-once", ok)
		if kind == "User" {
			_, err = c.iam.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name)})
			add("postcommit-DeleteUser-reconciled", errorCode(err, "NoSuchEntity"))
			u, e := c.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(name)})
			add("postcommit-DeleteUser-recreate-new-id", e == nil && u != nil && u.User != nil && aws.ToString(u.User.UserId) != oldID)
		} else {
			_, err = c.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
			add("postcommit-DeleteRole-reconciled", errorCode(err, "NoSuchEntity"))
			r, e := c.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
			add("postcommit-DeleteRole-recreate-new-id", e == nil && r != nil && r.Role != nil && aws.ToString(r.Role.RoleId) != oldID)
		}
	}
}

func probeLostKey(ctx context.Context, f Fixture, c operatorClients, add func(string, bool)) {
	var leaked *iam.CreateAccessKeyOutput
	observed, ok := withholdMutation(ctx, f, "CreateAccessKey", func(s *iam.Client) error {
		var e error
		leaked, e = s.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("recovery-key-user")})
		return e
	})
	add("postcommit-CreateAccessKey-withheld-once", ok && leaked == nil && len(observed.keyID) == 20 && len(observed.secret) == 40)
	keys, err := c.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String("recovery-key-user")})
	add("lost-key-identified-by-metadata", err == nil && keys != nil && len(keys.AccessKeyMetadata) == 1 && aws.ToString(keys.AccessKeyMetadata[0].AccessKeyId) == observed.keyID)
	lost := aws.Credentials{AccessKeyID: observed.keyID, SecretAccessKey: observed.secret}
	_, err = c.stsFor(lost).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("lost-key-commit-positive-control", err == nil)
	client, credentials, closeClient := newClient(f)
	defer closeClient()
	params := url.Values{"Action": {"ListAccessKeys"}, "Version": {"2010-05-08"}, "UserName": {"recovery-key-user"}}
	data, status, id, wireOK := signedIAM(ctx, client, credentials, f.bundle.IAMEndpoint, f.bundle.Region, "POST", params)
	add("lost-key-secret-not-redisclosed", wireOK && status == 200 && correlatedIAM(data, id, "ListAccessKeys") && observed.secret != "" && !strings.Contains(string(data), observed.secret) && !strings.Contains(string(data), "SecretAccessKey"))
	retry, err := c.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("recovery-key-user")})
	add("retry-create-allocates-distinct-key", err == nil && retry != nil && retry.AccessKey != nil && aws.ToString(retry.AccessKey.AccessKeyId) != observed.keyID && aws.ToString(retry.AccessKey.SecretAccessKey) != observed.secret)
	if err != nil || retry == nil || retry.AccessKey == nil {
		return
	}
	retryCred := aws.Credentials{AccessKeyID: aws.ToString(retry.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(retry.AccessKey.SecretAccessKey)}
	keys, err = c.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String("recovery-key-user")})
	add("lost-and-retry-consume-two-slots", err == nil && keys != nil && len(keys.AccessKeyMetadata) == 2)
	_, err = c.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("recovery-key-user")})
	add("lost-key-counts-toward-quota", errorCode(err, "LimitExceeded"))
	_, err = c.iam.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String("recovery-key-user"), AccessKeyId: aws.String(observed.keyID)})
	add("orphan-key-deleted", err == nil)
	_, err = c.iam.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String("recovery-key-user"), AccessKeyId: aws.String(retryCred.AccessKeyID)})
	add("retry-key-deleted", err == nil)
	_, err = c.stsFor(lost).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("orphan-key-now-rejected", errorCode(err, "UnrecognizedClientException"))
	_, err = c.stsFor(retryCred).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("retry-key-now-rejected", errorCode(err, "UnrecognizedClientException"))
	fresh, err := c.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("recovery-key-user")})
	add("fresh-key-rotation", err == nil && fresh != nil && fresh.AccessKey != nil)
	if err != nil || fresh == nil || fresh.AccessKey == nil {
		return
	}
	freshCred := aws.Credentials{AccessKeyID: aws.ToString(fresh.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(fresh.AccessKey.SecretAccessKey)}
	add("fresh-key-does-not-reuse-secret", freshCred.SecretAccessKey != observed.secret && freshCred.SecretAccessKey != retryCred.SecretAccessKey && freshCred.AccessKeyID != observed.keyID && freshCred.AccessKeyID != retryCred.AccessKeyID)
	identity, err := c.stsFor(freshCred).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("fresh-key-positive-control", err == nil && identity != nil && aws.ToString(identity.Arn) == "arn:aws:iam::"+f.bundle.Account+":user/recovery-key-user")
	data, status, id, wireOK = signedIAM(ctx, client, credentials, f.bundle.IAMEndpoint, f.bundle.Region, "POST", params)
	add("fresh-key-list-still-no-secret", wireOK && status == 200 && correlatedIAM(data, id, "ListAccessKeys") && !strings.Contains(string(data), observed.secret) && !strings.Contains(string(data), retryCred.SecretAccessKey) && !strings.Contains(string(data), freshCred.SecretAccessKey) && !strings.Contains(string(data), "SecretAccessKey"))
}

func cleanupRecovery(ctx context.Context, c operatorClients) bool {
	roles, err := c.iam.ListRoles(ctx, &iam.ListRolesInput{})
	if err != nil || roles == nil || roles.IsTruncated {
		return false
	}
	ok := true
	for _, role := range roles.Roles {
		policies, e := c.iam.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: role.RoleName})
		if e != nil || policies == nil || policies.IsTruncated {
			ok = false
			continue
		}
		for _, name := range policies.PolicyNames {
			_, e = c.iam.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: role.RoleName, PolicyName: aws.String(name)})
			ok = ok && e == nil
		}
		_, e = c.iam.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: role.RoleName})
		ok = ok && e == nil
	}
	users, err := c.iam.ListUsers(ctx, &iam.ListUsersInput{})
	if err != nil || users == nil || users.IsTruncated {
		return false
	}
	for _, user := range users.Users {
		if aws.ToString(user.UserName) == "bootstrap" {
			continue
		}
		keys, e := c.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: user.UserName})
		if e != nil || keys == nil || keys.IsTruncated {
			ok = false
			continue
		}
		for _, key := range keys.AccessKeyMetadata {
			_, e = c.iam.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: user.UserName, AccessKeyId: key.AccessKeyId})
			ok = ok && e == nil
		}
		policies, e := c.iam.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: user.UserName})
		if e != nil || policies == nil || policies.IsTruncated {
			ok = false
			continue
		}
		for _, name := range policies.PolicyNames {
			_, e = c.iam.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: user.UserName, PolicyName: aws.String(name)})
			ok = ok && e == nil
		}
		_, e = c.iam.DeleteUser(ctx, &iam.DeleteUserInput{UserName: user.UserName})
		ok = ok && e == nil
	}
	return ok
}
