// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type isolationSeed struct {
	fixture                          Fixture
	clients                          operatorClients
	userID, userARN, roleID, roleARN string
	user, session                    aws.Credentials
	userMarker, roleMarker           string
	state                            isolationState
	knownUser                        *types.User
	knownRole                        *types.Role
	knownKey                         *types.AccessKey
}

// Public state is compared in memory, never serialized into an artifact.
type isolationState struct {
	userIDs, roleIDs, keys        []string
	userPolicy, rolePolicy, trust string
}

func readIsolationState(ctx context.Context, c operatorClients) (isolationState, bool) {
	var state isolationState
	users, e1 := c.iam.ListUsers(ctx, &iam.ListUsersInput{})
	roles, e2 := c.iam.ListRoles(ctx, &iam.ListRolesInput{})
	keys, e3 := c.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String("isolation-user")})
	userPolicy, e4 := c.iam.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String("read")})
	rolePolicy, e5 := c.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyName: aws.String("read")})
	role, e6 := c.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("isolation-role")})
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || users == nil || roles == nil || keys == nil || userPolicy == nil || rolePolicy == nil || role == nil || role.Role == nil || users.IsTruncated || roles.IsTruncated || keys.IsTruncated {
		return state, false
	}
	for _, u := range users.Users {
		state.userIDs = append(state.userIDs, aws.ToString(u.UserId)+":"+aws.ToString(u.Arn))
	}
	for _, r := range roles.Roles {
		state.roleIDs = append(state.roleIDs, aws.ToString(r.RoleId)+":"+aws.ToString(r.Arn))
	}
	for _, k := range keys.AccessKeyMetadata {
		state.keys = append(state.keys, aws.ToString(k.AccessKeyId)+":"+string(k.Status))
	}
	state.userPolicy, state.rolePolicy, state.trust = aws.ToString(userPolicy.PolicyDocument), aws.ToString(rolePolicy.PolicyDocument), aws.ToString(role.Role.AssumeRolePolicyDocument)
	return state, true
}

func seedIsolation(ctx context.Context, f Fixture, label string, add func(string, bool)) (isolationSeed, bool) {
	s := isolationSeed{fixture: f, clients: clientsForOperator(f)}
	check := func(name string, ok bool) { add(label+"-"+name, ok) }
	identity, err := s.clients.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("bootstrap-positive-control", err == nil && identity != nil && aws.ToString(identity.Account) == f.bundle.Account && aws.ToString(identity.UserId) == f.bundle.UserID)
	user, err := s.clients.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("isolation-user")})
	check("seed-user", err == nil && user != nil && user.User != nil)
	if err != nil || user == nil || user.User == nil {
		return s, false
	}
	s.userID, s.userARN = aws.ToString(user.User.UserId), aws.ToString(user.User.Arn)
	s.knownUser = user.User
	key, err := s.clients.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("isolation-user")})
	check("seed-user-key", err == nil && key != nil && key.AccessKey != nil)
	if err != nil || key == nil || key.AccessKey == nil {
		return s, false
	}
	s.user = aws.Credentials{AccessKeyID: aws.ToString(key.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(key.AccessKey.SecretAccessKey)}
	s.knownKey = key.AccessKey
	_, err = s.clients.iam.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String("read"), PolicyDocument: aws.String(identityPolicy("iam:GetUser", s.userARN))})
	check("seed-user-policy", err == nil)
	role, err := s.clients.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("isolation-role"), AssumeRolePolicyDocument: aws.String(trustPolicy(s.userARN))})
	check("seed-role", err == nil && role != nil && role.Role != nil)
	if err != nil || role == nil || role.Role == nil {
		return s, false
	}
	s.roleID, s.roleARN = aws.ToString(role.Role.RoleId), aws.ToString(role.Role.Arn)
	s.knownRole = role.Role
	_, err = s.clients.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("isolation-other"), AssumeRolePolicyDocument: aws.String(trustPolicy(f.bundle.ARN))})
	check("seed-pagination-role", err == nil)
	_, err = s.clients.iam.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyName: aws.String("read"), PolicyDocument: aws.String(identityPolicy("iam:GetRole", s.roleARN))})
	check("seed-role-policy", err == nil)
	userIdentity, err := s.clients.stsFor(s.user).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("user-positive-control", err == nil && userIdentity != nil && aws.ToString(userIdentity.UserId) == s.userID)
	session, err := s.clients.stsFor(s.user).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(s.roleARN), RoleSessionName: aws.String("isolation-session")})
	check("seed-session", err == nil && session != nil && session.Credentials != nil)
	if err != nil || session == nil || session.Credentials == nil {
		return s, false
	}
	s.session = aws.Credentials{AccessKeyID: aws.ToString(session.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(session.Credentials.SecretAccessKey), SessionToken: aws.ToString(session.Credentials.SessionToken)}
	sessionIdentity, err := s.clients.stsFor(s.session).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("session-positive-control", err == nil && sessionIdentity != nil && aws.ToString(sessionIdentity.UserId) == s.roleID+":isolation-session")
	users, err := s.clients.iam.ListUsers(ctx, &iam.ListUsersInput{MaxItems: aws.Int32(1)})
	check("seed-user-marker", err == nil && users != nil && users.IsTruncated && aws.ToString(users.Marker) != "")
	if err != nil || users == nil || !users.IsTruncated || aws.ToString(users.Marker) == "" {
		return s, false
	}
	s.userMarker = aws.ToString(users.Marker)
	roles, err := s.clients.iam.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1)})
	check("seed-role-marker", err == nil && roles != nil && roles.IsTruncated && aws.ToString(roles.Marker) != "")
	if err != nil || roles == nil || !roles.IsTruncated || aws.ToString(roles.Marker) == "" {
		return s, false
	}
	s.roleMarker = aws.ToString(roles.Marker)
	var ok bool
	s.state, ok = readIsolationState(ctx, s.clients)
	check("initial-public-state", ok && len(s.state.userIDs) == 2 && len(s.state.roleIDs) == 2 && len(s.state.keys) == 1)
	return s, ok
}

// RunIsolation is an explicit lab/operator suite with independent live processes.
// All identity and mutation assertions use public APIs and the pinned official SDK.
func RunIsolation(ctx context.Context, server string) (report Report) {
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Passed: true}
	add := func(name string, ok bool) {
		report.Cases = append(report.Cases, Case{"IAM-ISOLATION-001", name, ok})
		report.Passed = report.Passed && ok
	}
	info, err := os.Stat(server)
	if !filepath.IsAbs(server) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		add("reviewed-executable-input", false)
		return
	}
	root, err := os.MkdirTemp("", "aervium-isolation-")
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
	for _, scenario := range []struct{ name, otherAccount string }{{"different-account", "000000000002"}, {"same-account", "000000000001"}} {
		runIsolationPair(ctx, server, root, scenario.name, scenario.otherAccount, add)
	}
	return
}

func runIsolationPair(ctx context.Context, server, root, mode, otherAccount string, add func(string, bool)) {
	check := func(name string, ok bool) { add(mode+"-"+name, ok) }
	a, err := startOperatorProcess(ctx, server, root, "000000000001", nil)
	check("a-start", err == nil)
	if err != nil {
		return
	}
	defer func() {
		check("a-stop", a.stop(false))
		_, e := os.Lstat(filepath.Dir(a.path))
		check("a-fixture-removal", os.IsNotExist(e))
	}()
	b, err := startOperatorProcess(ctx, server, root, otherAccount, nil)
	check("b-start", err == nil)
	if err != nil {
		return
	}
	defer func() {
		check("b-stop", b.stop(false))
		_, e := os.Lstat(filepath.Dir(b.path))
		check("b-fixture-removal", os.IsNotExist(e))
	}()
	check("independent-fixtures", a.path != b.path && a.fixture.bundle.IAMEndpoint != b.fixture.bundle.IAMEndpoint && a.fixture.bundle.STSEndpoint != b.fixture.bundle.STSEndpoint && string(a.fixture.ca) != string(b.fixture.ca) && a.fixture.bundle.AccessKeyID != b.fixture.bundle.AccessKeyID)
	left, ok := seedIsolation(ctx, a.fixture, "a", check)
	defer left.clients.close()
	if !ok {
		return
	}
	right, ok := seedIsolation(ctx, b.fixture, "b", check)
	defer right.clients.close()
	if !ok {
		return
	}
	check("distinct-immutable-identities", left.userID != right.userID && left.roleID != right.roleID && left.user.AccessKeyID != right.user.AccessKeyID && left.session.AccessKeyID != right.session.AccessKeyID && left.session.SessionToken != right.session.SessionToken)
	check("configured-account-and-arn-relationship", (left.userARN == right.userARN) == (mode == "same-account") && (left.roleARN == right.roleARN) == (mode == "same-account"))
	cursorIsolation := checkForeignCursorIsolation(ctx, left, right)
	for _, direction := range []struct {
		name           string
		local, foreign isolationSeed
	}{{"a", left, right}, {"b", right, left}} {
		probeIsolationDirection(ctx, direction.local, direction.foreign, direction.name, check)
	}
	for _, side := range []struct {
		name string
		seed isolationSeed
	}{{"a", left}, {"b", right}} {
		state, ok := readIsolationState(ctx, side.seed.clients)
		check(side.name+"-public-state-unchanged", ok && reflect.DeepEqual(state, side.seed.state) && cursorIsolation)
	}
	probeIsolationRevocation(ctx, left, right, check)
}

func probeIsolationDirection(ctx context.Context, local, foreign isolationSeed, label string, add func(string, bool)) {
	check := func(name string, ok bool) { add(label+"-"+name, ok) }
	c := local.clients
	for _, credential := range []struct {
		name  string
		value aws.Credentials
	}{{"foreign-bootstrap", foreign.clients.bootstrap}, {"foreign-user-key", foreign.user}, {"foreign-session", foreign.session}} {
		_, err := c.stsFor(credential.value).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		check(credential.name+"-rejected", errorCode(err, "UnrecognizedClientException"))
	}
	mixed := local.user
	mixed.SecretAccessKey = foreign.user.SecretAccessKey
	_, err := c.stsFor(mixed).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("foreign-secret-rejected", errorCode(err, "SignatureDoesNotMatch"))
	mixed = local.session
	mixed.SessionToken = foreign.session.SessionToken
	_, err = c.stsFor(mixed).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("foreign-token-rejected", errorCode(err, "UnrecognizedClientException"))
	_, err = c.iam.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String("isolation-user"), AccessKeyId: aws.String(foreign.user.AccessKeyID), Status: "Inactive"})
	check("foreign-key-update-rejected", errorCode(err, "NoSuchEntity"))
	_, err = c.iam.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String("isolation-user"), AccessKeyId: aws.String(foreign.user.AccessKeyID)})
	check("foreign-key-delete-rejected", errorCode(err, "NoSuchEntity"))
	_, err = c.iam.ListUsers(ctx, &iam.ListUsersInput{Marker: aws.String(foreign.userMarker)})
	check("foreign-user-marker-rejected", errorCode(err, "ValidationError"))
	_, err = c.iam.ListRoles(ctx, &iam.ListRolesInput{Marker: aws.String(foreign.roleMarker)})
	check("foreign-role-marker-rejected", errorCode(err, "ValidationError"))
	users, err := c.iam.ListUsers(ctx, &iam.ListUsersInput{Marker: aws.String(local.userMarker)})
	check("own-user-marker-positive-control", err == nil && users != nil && !users.IsTruncated && len(users.Users) == 1 && aws.ToString(users.Users[0].UserId) == local.userID)
	roles, err := c.iam.ListRoles(ctx, &iam.ListRolesInput{Marker: aws.String(local.roleMarker)})
	check("own-role-marker-positive-control", err == nil && roles != nil && !roles.IsTruncated && len(roles.Roles) == 1 && aws.ToString(roles.Roles[0].RoleId) == local.roleID)
	_, err = c.stsFor(local.user).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String("arn:aws:iam::000000000003:role/isolation-role"), RoleSessionName: aws.String("foreign-account")})
	check("foreign-account-id-rejected", errorCode(err, "ValidationError"))
	assumed, err := c.stsFor(local.user).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(foreign.roleARN), RoleSessionName: aws.String("arn-substitution")})
	if local.fixture.bundle.Account != foreign.fixture.bundle.Account {
		check("role-arn-account-binding", errorCode(err, "ValidationError"))
	} else {
		// Equal ARNs resolve to the local process's role, never the foreign ID.
		check("role-arn-account-binding", err == nil && assumed != nil && assumed.AssumedRoleUser != nil && aws.ToString(assumed.AssumedRoleUser.AssumedRoleId) == local.roleID+":arn-substitution")
	}
	_, err = c.iam.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyDocument: aws.String(trustPolicy(foreign.userARN))})
	check("trust-principal-account-binding", (local.fixture.bundle.Account != foreign.fixture.bundle.Account && errorCode(err, "MalformedPolicyDocument")) || (local.fixture.bundle.Account == foreign.fixture.bundle.Account && err == nil))
	assumed, err = c.stsFor(local.user).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(local.roleARN), RoleSessionName: aws.String("local-trust-control")})
	check("own-trust-positive-control", err == nil && assumed != nil && assumed.AssumedRoleUser != nil && aws.ToString(assumed.AssumedRoleUser.AssumedRoleId) == local.roleID+":local-trust-control")
	malformed := strings.Replace(identityPolicy("iam:GetUser", local.userARN), `"Resource":`, `"Unknown":true,"Resource":`, 1)
	_, err = c.iam.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String("read"), PolicyDocument: aws.String(malformed)})
	check("unknown-policy-key-rejected", errorCode(err, "MalformedPolicyDocument"))
	policy, err := c.iam.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String("read")})
	text, decodeErr := url.QueryUnescape(aws.ToString(policyDocument(policy)))
	check("policy-preserved", err == nil && policy != nil && decodeErr == nil && text == identityPolicy("iam:GetUser", local.userARN))
	user, err := c.iamFor(local.user).GetUser(ctx, &iam.GetUserInput{})
	check("own-user-policy-positive-control", err == nil && user != nil && user.User != nil && aws.ToString(user.User.UserId) == local.userID)
	_, err = c.iamFor(local.user).GetUser(ctx, &iam.GetUserInput{UserName: aws.String("bootstrap")})
	check("own-policy-does-not-expand", errorCode(err, "AccessDenied"))
}

func policyDocument(out *iam.GetUserPolicyOutput) *string {
	if out == nil {
		return nil
	}
	return out.PolicyDocument
}

func probeIsolationRevocation(ctx context.Context, left, right isolationSeed, check func(string, bool)) {
	_, err := left.clients.iam.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String("isolation-user"), AccessKeyId: aws.String(left.user.AccessKeyID), Status: "Inactive"})
	check("a-key-revocation", err == nil)
	// Requests begin after acknowledged revocation. Both processes stay live.
	var wg sync.WaitGroup
	results := make(chan bool, 16)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, e := left.clients.stsFor(left.user).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
			results <- errorCode(e, "UnrecognizedClientException")
		}()
		go func() {
			defer wg.Done()
			out, e := right.clients.stsFor(right.user).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
			results <- e == nil && out != nil && aws.ToString(out.UserId) == right.userID
		}()
	}
	wg.Wait()
	close(results)
	ok := true
	for passed := range results {
		ok = ok && passed
	}
	check("concurrent-revocation-isolation", ok)
	_, err = left.clients.iam.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String("isolation-user"), AccessKeyId: aws.String(left.user.AccessKeyID)})
	check("a-old-key-deleted", err == nil)
	_, err = left.clients.iam.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String("read")})
	check("a-user-policy-deleted", err == nil)
	_, err = left.clients.iam.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String("isolation-user")})
	check("a-user-deleted", err == nil)
	user, err := left.clients.iam.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("isolation-user")})
	check("a-recreated-user-new-id", err == nil && user != nil && user.User != nil && aws.ToString(user.User.UserId) != left.userID && aws.ToString(user.User.Arn) == left.userARN)
	if err != nil || user == nil || user.User == nil {
		return
	}
	key, err := left.clients.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("isolation-user")})
	check("a-recreated-user-key", err == nil && key != nil && key.AccessKey != nil)
	if err != nil || key == nil || key.AccessKey == nil {
		return
	}
	credentials := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(key.AccessKey.SecretAccessKey)}
	_, err = left.clients.stsFor(credentials).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(left.roleARN), RoleSessionName: aws.String("recreated-user")})
	check("a-old-trust-does-not-rebind", errorCode(err, "AccessDenied"))
	other, err := right.clients.stsFor(right.user).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(right.roleARN), RoleSessionName: aws.String("unaffected-user")})
	check("b-original-trust-unaffected", err == nil && other != nil && other.AssumedRoleUser != nil && aws.ToString(other.AssumedRoleUser.AssumedRoleId) == right.roleID+":unaffected-user")
	_, err = left.clients.iam.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyName: aws.String("read")})
	check("a-role-policy-deleted", err == nil)
	_, err = left.clients.iam.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String("isolation-role")})
	check("a-role-deleted", err == nil)
	_, err = left.clients.stsFor(left.session).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("a-deleted-role-session-rejected", errorCode(err, "UnrecognizedClientException"))
	identity, err := right.clients.stsFor(right.session).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("b-original-session-unaffected", err == nil && identity != nil && aws.ToString(identity.UserId) == right.roleID+":isolation-session")
	role, err := left.clients.iam.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("isolation-role"), AssumeRolePolicyDocument: aws.String(trustPolicy(left.userARN))})
	check("a-recreated-role-new-id", err == nil && role != nil && role.Role != nil && aws.ToString(role.Role.RoleId) != left.roleID && aws.ToString(role.Role.Arn) == left.roleARN)
	if err != nil || role == nil || role.Role == nil {
		return
	}
	fresh, err := left.clients.stsFor(credentials).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(left.roleARN), RoleSessionName: aws.String("recreated-role")})
	check("a-recreated-role-positive-control", err == nil && fresh != nil && fresh.AssumedRoleUser != nil && aws.ToString(fresh.AssumedRoleUser.AssumedRoleId) == aws.ToString(role.Role.RoleId)+":recreated-role")
}

// Both processes deliberately use identical target/policy names. Even equal
// account/ARN strings cannot make a foreign opaque cursor valid locally.
func checkForeignCursorIsolation(ctx context.Context, left, right isolationSeed) (passed bool) {
	const temporary = "z-foreign-cursor"
	const userDeny = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`
	const roleDeny = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`
	type side struct {
		seed    isolationSeed
		key     *types.AccessKey
		markers [3]string
	}
	sides := []side{{seed: left}, {seed: right}}
	for _, s := range sides {
		b := s.seed.fixture.bundle
		if s.seed.clients.iam == nil || s.seed.clients.stsFor == nil || s.seed.knownUser == nil || s.seed.knownRole == nil ||
			b.Account == "" || b.IAMEndpoint == "" || b.STSEndpoint == "" ||
			len(s.seed.clients.bootstrap.AccessKeyID) != 20 || len(s.seed.clients.bootstrap.SecretAccessKey) != 40 || s.seed.clients.bootstrap.SessionToken != "" ||
			!userFields(s.seed.knownUser, "isolation-user", "/", b.Account) || !accessKeyFields(s.seed.knownKey, "isolation-user") ||
			s.seed.userID != aws.ToString(s.seed.knownUser.UserId) || s.seed.userARN != aws.ToString(s.seed.knownUser.Arn) ||
			s.seed.user.AccessKeyID != aws.ToString(s.seed.knownKey.AccessKeyId) || s.seed.user.SecretAccessKey != aws.ToString(s.seed.knownKey.SecretAccessKey) || s.seed.user.SessionToken != "" ||
			s.seed.roleID != aws.ToString(s.seed.knownRole.RoleId) || s.seed.roleARN != aws.ToString(s.seed.knownRole.Arn) ||
			!roleFields(s.seed.knownRole, "isolation-role", "/", b.Account, trustPolicy(s.seed.userARN), 3600, s.seed.knownRole.Description) ||
			len(s.seed.session.AccessKeyID) != 20 || len(s.seed.session.SecretAccessKey) != 40 || len(s.seed.session.SessionToken) < 40 ||
			s.seed.session.AccessKeyID == s.seed.user.AccessKeyID {
			return false
		}
	}
	if left.clients.iam == right.clients.iam || left.fixture.bundle.IAMEndpoint == right.fixture.bundle.IAMEndpoint || left.fixture.bundle.STSEndpoint == right.fixture.bundle.STSEndpoint ||
		left.user.AccessKeyID == right.user.AccessKeyID || left.session.AccessKeyID == right.session.AccessKeyID {
		return false
	}
	preserved := func(check context.Context, s side, active bool) bool {
		state, ok := readIsolationState(check, s.seed.clients)
		expected := s.seed.state
		expected.keys = slices.Clone(expected.keys)
		keys := []knownKey{{s.seed.knownKey, types.StatusTypeActive}}
		userPolicies := []knownPolicy{{"read", identityPolicy("iam:GetUser", s.seed.userARN)}}
		rolePolicies := []knownPolicy{{"read", identityPolicy("iam:GetRole", s.seed.roleARN)}}
		if active {
			if s.key == nil {
				return false
			}
			expected.keys = append(expected.keys, aws.ToString(s.key.AccessKeyId)+":Active")
			slices.Sort(expected.keys)
			keys = append(keys, knownKey{s.key, types.StatusTypeActive})
			userPolicies = append(userPolicies, knownPolicy{temporary, userDeny})
			rolePolicies = append(rolePolicies, knownPolicy{temporary, roleDeny})
		}
		if !ok || !reflect.DeepEqual(state, expected) || !userPreserved(check, s.seed.clients.iam, s.seed.knownUser) ||
			!rolePreserved(check, s.seed.clients.iam, s.seed.knownRole, trustPolicy(s.seed.userARN)) ||
			!keysPreserved(check, s.seed.clients.iam, "isolation-user", keys) ||
			!userPoliciesPreserved(check, s.seed.clients.iam, "isolation-user", userPolicies) ||
			!rolePoliciesPreserved(check, s.seed.clients.iam, "isolation-role", rolePolicies) {
			return false
		}
		ownSDK, heldSDK := s.seed.clients.stsFor(s.seed.user), s.seed.clients.stsFor(s.seed.session)
		if ownSDK == nil || heldSDK == nil {
			return false
		}
		own, e := ownSDK.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		if e != nil || !callerIdentityFields(own, s.seed.fixture.bundle.Account, s.seed.userID, s.seed.userARN) {
			return false
		}
		held, e := heldSDK.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		return e == nil && callerIdentityFields(held, s.seed.fixture.bundle.Account, s.seed.roleID+":isolation-session",
			"arn:aws:sts::"+s.seed.fixture.bundle.Account+":assumed-role/isolation-role/isolation-session")
	}
	// Both absence proofs and complete baselines precede registration or any write.
	for _, s := range sides {
		if !preserved(ctx, s, false) {
			return false
		}
		_, e := s.seed.clients.iam.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String(temporary)})
		if !errorCode(e, "NoSuchEntity") {
			return false
		}
		_, e = s.seed.clients.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyName: aws.String(temporary)})
		if !errorCode(e, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		restored := true
		for _, s := range sides {
			if s.key != nil {
				_, e := s.seed.clients.iam.DeleteAccessKey(clean, &iam.DeleteAccessKeyInput{UserName: aws.String("isolation-user"), AccessKeyId: s.key.AccessKeyId})
				if e != nil && !errorCode(e, "NoSuchEntity") {
					restored = false
				}
			}
			_, u := s.seed.clients.iam.DeleteUserPolicy(clean, &iam.DeleteUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String(temporary)})
			_, ua := s.seed.clients.iam.GetUserPolicy(clean, &iam.GetUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String(temporary)})
			_, r := s.seed.clients.iam.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyName: aws.String(temporary)})
			_, ra := s.seed.clients.iam.GetRolePolicy(clean, &iam.GetRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyName: aws.String(temporary)})
			if (u != nil && !errorCode(u, "NoSuchEntity")) || !errorCode(ua, "NoSuchEntity") || (r != nil && !errorCode(r, "NoSuchEntity")) || !errorCode(ra, "NoSuchEntity") {
				restored = false
			}
			if !preserved(clean, s, false) {
				restored = false
			}
		}
		if !restored {
			passed = false
		}
	}()
	for i := range sides {
		s := &sides[i]
		c := s.seed.clients.iam
		out, e := c.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("isolation-user")})
		if e != nil || out == nil || !accessKeyFields(out.AccessKey, "isolation-user") {
			return false
		}
		keyID := aws.ToString(out.AccessKey.AccessKeyId)
		for _, other := range sides {
			if keyID == other.seed.user.AccessKeyID || keyID == other.seed.clients.bootstrap.AccessKeyID || keyID == other.seed.session.AccessKeyID ||
				(other.key != nil && keyID == aws.ToString(other.key.AccessKeyId)) {
				return false
			}
		}
		s.key = out.AccessKey
		_, e = c.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("isolation-user"), PolicyName: aws.String(temporary), PolicyDocument: aws.String(userDeny)})
		if e != nil {
			return false
		}
		_, e = c.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("isolation-role"), PolicyName: aws.String(temporary), PolicyDocument: aws.String(roleDeny)})
		if e != nil || !preserved(ctx, *s, true) {
			return false
		}
		first := s.seed.knownKey
		if aws.ToString(first.AccessKeyId) > aws.ToString(s.key.AccessKeyId) {
			first = s.key
		}
		page, e := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String("isolation-user"), MaxItems: aws.Int32(1)})
		if e != nil || !keyPageFields(page, first, true) {
			return false
		}
		s.markers[0] = aws.ToString(page.Marker)
		up, e := c.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String("isolation-user"), MaxItems: aws.Int32(1)})
		if e != nil || up == nil || !policyPageFields(up.PolicyNames, up.Marker, up.IsTruncated, "read", true) {
			return false
		}
		s.markers[1] = aws.ToString(up.Marker)
		rp, e := c.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String("isolation-role"), MaxItems: aws.Int32(1)})
		if e != nil || rp == nil || !policyPageFields(rp.PolicyNames, rp.Marker, rp.IsTruncated, "read", true) {
			return false
		}
		s.markers[2] = aws.ToString(rp.Marker)
	}
	for i, s := range sides {
		foreign := sides[1-i]
		for family, marker := range foreign.markers {
			var e error
			switch family {
			case 0:
				_, e = s.seed.clients.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String("isolation-user"), Marker: aws.String(marker), MaxItems: aws.Int32(1)})
			case 1:
				_, e = s.seed.clients.iam.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String("isolation-user"), Marker: aws.String(marker), MaxItems: aws.Int32(1)})
			case 2:
				_, e = s.seed.clients.iam.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String("isolation-role"), Marker: aws.String(marker), MaxItems: aws.Int32(1)})
			}
			if !errorCode(e, "ValidationError") || !preserved(ctx, s, true) || !preserved(ctx, foreign, true) {
				return false
			}
		}
		last := s.seed.knownKey
		if aws.ToString(s.key.AccessKeyId) > aws.ToString(last.AccessKeyId) {
			last = s.key
		}
		kp, e := s.seed.clients.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String("isolation-user"), Marker: aws.String(s.markers[0]), MaxItems: aws.Int32(1)})
		if e != nil || !keyPageFields(kp, last, false) {
			return false
		}
		up, e := s.seed.clients.iam.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String("isolation-user"), Marker: aws.String(s.markers[1]), MaxItems: aws.Int32(1)})
		if e != nil || up == nil || !policyPageFields(up.PolicyNames, up.Marker, up.IsTruncated, temporary, false) {
			return false
		}
		rp, e := s.seed.clients.iam.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String("isolation-role"), Marker: aws.String(s.markers[2]), MaxItems: aws.Int32(1)})
		if e != nil || rp == nil || !policyPageFields(rp.PolicyNames, rp.Marker, rp.IsTruncated, temporary, false) || !preserved(ctx, s, true) {
			return false
		}
	}
	return true
}
