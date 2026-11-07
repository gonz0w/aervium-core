// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/url"
	"os"
	"path/filepath"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// RunProcessReset is operator-only. It uses process signals and the public SDK,
// with no Core imports, state inspection, fake clock, ambient credentials or AWS.
// It covers same-binary restart; distinct-revision upgrade/rollback remains open.
func RunProcessReset(ctx context.Context, server string) (report Report) {
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Passed: true}
	add := func(name string, passed bool) {
		report.Cases = append(report.Cases, Case{"M1-RESET-001", name, passed})
		report.Passed = report.Passed && passed
	}
	info, err := os.Stat(server)
	if !filepath.IsAbs(server) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		add("reviewed-executable-input", false)
		return
	}
	root, err := os.MkdirTemp("", "aervium-reset-")
	if err != nil {
		add("protected-operator-root", false)
		return
	}
	// Resolve the OS temp-directory alias so readiness confinement compares real paths.
	defer func() { add("operator-root-cleanup", os.RemoveAll(root) == nil) }()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		add("protected-operator-root", false)
		return
	}
	root = resolved
	for _, mode := range []struct {
		name string
		kill bool
	}{{"graceful", false}, {"killed", true}} {
		runResetCycle(ctx, server, server, root, mode.name, mode.kill, add)
	}
	return
}

func runResetCycle(ctx context.Context, oldServer, nextServer, root, mode string, kill bool, add func(string, bool)) {
	check := func(name string, ok bool) { add(mode+"-"+name, ok) }
	old, err := startOperatorProcess(ctx, oldServer, root, "000000000001", nil)
	check("initial-start", err == nil)
	if err != nil {
		return
	}
	defer old.stop(true)
	before := clientsForOperator(old.fixture)
	defer before.close()
	_, err = before.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("bootstrap-positive-control", err == nil)
	user, err := before.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("reset-user")})
	check("seed-user", err == nil && user != nil && user.User != nil)
	if err != nil || user == nil || user.User == nil {
		return
	}
	key, err := before.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("reset-user")})
	check("seed-user-key", err == nil && key != nil && key.AccessKey != nil)
	if err != nil || key == nil || key.AccessKey == nil {
		return
	}
	userCredentials := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(key.AccessKey.SecretAccessKey)}
	_, err = before.iam.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("reset-user"), PolicyName: aws.String("read"), PolicyDocument: aws.String(identityPolicy("iam:GetUser", aws.ToString(user.User.Arn)))})
	check("seed-user-policy", err == nil)
	_, err = before.iam.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("bootstrap"), PolicyName: aws.String("reset-extra"), PolicyDocument: aws.String(identityPolicy("iam:GetUser", aws.ToString(user.User.Arn)))})
	check("seed-bootstrap-extra-policy", err == nil)
	role, err := before.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("reset-role"), AssumeRolePolicyDocument: aws.String(trustPolicy(aws.ToString(user.User.Arn)))})
	check("seed-role", err == nil && role != nil && role.Role != nil)
	if err != nil || role == nil || role.Role == nil {
		return
	}
	_, err = before.iam.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("reset-role"), PolicyName: aws.String("read"), PolicyDocument: aws.String(identityPolicy("iam:GetRole", aws.ToString(role.Role.Arn)))})
	check("seed-role-policy", err == nil)
	userSTS := before.stsFor(userCredentials)
	_, err = userSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("user-key-positive-control", err == nil)
	session, err := userSTS.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: role.Role.Arn, RoleSessionName: aws.String("reset-session")})
	check("seed-session", err == nil && session != nil && session.Credentials != nil)
	if err != nil || session == nil || session.Credentials == nil {
		return
	}
	sessionCredentials := aws.Credentials{AccessKeyID: aws.ToString(session.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(session.Credentials.SecretAccessKey), SessionToken: aws.ToString(session.Credentials.SessionToken)}
	_, err = before.stsFor(sessionCredentials).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("session-positive-control", err == nil)
	page, err := before.iam.ListUsers(ctx, &iam.ListUsersInput{MaxItems: aws.Int32(1)})
	check("seed-marker", err == nil && page != nil && page.IsTruncated && aws.ToString(page.Marker) != "")
	if err != nil || page == nil || !page.IsTruncated || aws.ToString(page.Marker) == "" {
		return
	}
	addresses := make([]string, 0, 2)
	for _, endpoint := range []string{old.fixture.bundle.IAMEndpoint, old.fixture.bundle.STSEndpoint} {
		u, _ := url.Parse(endpoint)
		addresses = append(addresses, u.Host)
	}
	check("process-stop", old.stop(kill))
	if !kill {
		_, err = os.Lstat(filepath.Dir(old.path))
		check("graceful-fixture-removal", os.IsNotExist(err))
	}
	fresh, err := startOperatorProcess(ctx, nextServer, root, "000000000001", addresses)
	check("restart-same-authorities", err == nil)
	if err != nil {
		return
	}
	defer func() {
		check("replacement-stop", fresh.stop(false))
		_, e := os.Lstat(filepath.Dir(fresh.path))
		check("replacement-fixture-removal", os.IsNotExist(e))
	}()
	check("unchanged-endpoints", fresh.fixture.bundle.IAMEndpoint == old.fixture.bundle.IAMEndpoint && fresh.fixture.bundle.STSEndpoint == old.fixture.bundle.STSEndpoint)
	check("fresh-bootstrap-and-ca", fresh.fixture.bundle.AccessKeyID != old.fixture.bundle.AccessKeyID && fresh.fixture.bundle.SecretAccessKey != old.fixture.bundle.SecretAccessKey && fresh.fixture.bundle.UserID != old.fixture.bundle.UserID && string(fresh.fixture.ca) != string(old.fixture.ca))
	after := clientsForOperator(fresh.fixture)
	defer after.close()
	identity, err := after.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("new-bootstrap-positive-control", err == nil && identity != nil && aws.ToString(identity.UserId) == fresh.fixture.bundle.UserID)
	for _, c := range []struct {
		name        string
		credentials aws.Credentials
	}{{"old-bootstrap", before.bootstrap}, {"old-user-key", userCredentials}, {"old-session", sessionCredentials}} {
		_, err = after.stsFor(c.credentials).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		check(c.name+"-modeled-rejection", errorCode(err, "UnrecognizedClientException"))
	}
	users, err := after.iam.ListUsers(ctx, &iam.ListUsersInput{})
	check("only-fresh-bootstrap-user", err == nil && users != nil && !users.IsTruncated && len(users.Users) == 1 && aws.ToString(users.Users[0].UserId) == fresh.fixture.bundle.UserID)
	keys, err := after.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{})
	check("only-fresh-bootstrap-key", err == nil && keys != nil && !keys.IsTruncated && len(keys.AccessKeyMetadata) == 1 && aws.ToString(keys.AccessKeyMetadata[0].AccessKeyId) == fresh.fixture.bundle.AccessKeyID)
	roles, err := after.iam.ListRoles(ctx, &iam.ListRolesInput{})
	check("no-previous-roles", err == nil && roles != nil && !roles.IsTruncated && len(roles.Roles) == 0)
	policies, err := after.iam.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String("bootstrap")})
	check("only-fresh-bootstrap-policy", err == nil && policies != nil && !policies.IsTruncated && len(policies.PolicyNames) == 1 && policies.PolicyNames[0] == "bootstrap-admin")
	_, err = after.iam.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("reset-user")})
	check("previous-user-missing", errorCode(err, "NoSuchEntity"))
	_, err = after.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("reset-role")})
	check("previous-role-missing", errorCode(err, "NoSuchEntity"))
	_, err = after.iam.ListUsers(ctx, &iam.ListUsersInput{Marker: page.Marker})
	check("previous-marker-rejected", errorCode(err, "ValidationError"))
}
