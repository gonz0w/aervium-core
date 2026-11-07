// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"bytes"
	"context"
	"encoding/xml"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

// XML is admitted by the independent strict envelope guard before decoding.
// No product serializer/types or SDK operation transport is used for raw calls.
type rawQueryResult struct {
	Started, Finished                              time.Time `xml:"-"`
	User                                           *iamtypes.User
	Role                                           *iamtypes.Role
	AccessKey                                      *iamtypes.AccessKey
	Users                                          []iamtypes.User              `xml:"Users>member"`
	Roles                                          []iamtypes.Role              `xml:"Roles>member"`
	Keys                                           []iamtypes.AccessKeyMetadata `xml:"AccessKeyMetadata>member"`
	PolicyNames                                    []string                     `xml:"PolicyNames>member"`
	IsTruncated                                    bool
	Marker                                         *string
	UserName, RoleName, PolicyName, PolicyDocument *string
	Account, UserId, Arn                           *string
	Credentials                                    *ststypes.Credentials
	AssumedRoleUser                                *ststypes.AssumedRoleUser
	PackedPolicySize                               *int32
}

func decodeRawResult(data []byte, service, action, id string) (rawQueryResult, bool) {
	var result rawQueryResult
	if !querySuccessEnvelope(data, service, 200, action, id) {
		return result, false
	}
	_, shape, _ := successResult(action)
	if len(shape.children) == 0 {
		return result, true
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err != nil {
			return result, false
		}
		if start, ok := token.(xml.StartElement); ok {
			if start.Name.Local == action+"Result" {
				err := decoder.DecodeElement(&result, &start)
				return result, err == nil
			}
		}
	}
}

type rawPublicState struct {
	Users                      []iamtypes.User
	Roles                      []iamtypes.Role
	Keys                       map[string][]iamtypes.AccessKeyMetadata
	UserPolicies, RolePolicies map[string][]knownPolicy
}

// Complete bounded SDK inventory is the preservation observer. Credentials and
// raw URLs never become report fields. Reject truncation rather than discovering
// unbounded cleanup work from server-controlled pages.
func readRawState(ctx context.Context, admin *iam.Client, account string) (rawPublicState, bool) {
	state := rawPublicState{Keys: map[string][]iamtypes.AccessKeyMetadata{}, UserPolicies: map[string][]knownPolicy{}, RolePolicies: map[string][]knownPolicy{}}
	users, err := admin.ListUsers(ctx, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
	if err != nil || users == nil || users.IsTruncated || users.Marker != nil || len(users.Users) > 100 {
		return state, false
	}
	roles, err := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
	if err != nil || roles == nil || roles.IsTruncated || roles.Marker != nil || len(roles.Roles) > 100 {
		return state, false
	}
	state.Users, state.Roles = users.Users, roles.Roles
	for _, user := range state.Users {
		name := aws.ToString(user.UserName)
		if !userFields(&user, name, aws.ToString(user.Path), account) {
			return state, false
		}
		keys, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &name, MaxItems: aws.Int32(1000)})
		if err != nil || keys == nil || keys.IsTruncated || keys.Marker != nil || len(keys.AccessKeyMetadata) > 2 {
			return state, false
		}
		seen := map[string]bool{}
		for _, key := range keys.AccessKeyMetadata {
			id := aws.ToString(key.AccessKeyId)
			if aws.ToString(key.UserName) != name || len(id) != 20 || strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" || seen[id] || !validCreateDate(key.CreateDate) || (key.Status != iamtypes.StatusTypeActive && key.Status != iamtypes.StatusTypeInactive) {
				return state, false
			}
			seen[id] = true
		}
		state.Keys[name] = keys.AccessKeyMetadata
		policies, err := admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: &name, MaxItems: aws.Int32(1000)})
		if err != nil || policies == nil || policies.IsTruncated || policies.Marker != nil || len(policies.PolicyNames) > 10 {
			return state, false
		}
		state.UserPolicies[name] = nil
		for _, policy := range policies.PolicyNames {
			out, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: &name, PolicyName: &policy})
			if err != nil || out == nil || aws.ToString(out.UserName) != name || aws.ToString(out.PolicyName) != policy {
				return state, false
			}
			text, err := url.QueryUnescape(aws.ToString(out.PolicyDocument))
			if err != nil {
				return state, false
			}
			state.UserPolicies[name] = append(state.UserPolicies[name], knownPolicy{policy, text})
		}
	}
	for _, role := range state.Roles {
		name := aws.ToString(role.RoleName)
		trust, err := url.QueryUnescape(aws.ToString(role.AssumeRolePolicyDocument))
		if err != nil || !roleFields(&role, name, aws.ToString(role.Path), account, trust, aws.ToInt32(role.MaxSessionDuration), role.Description) {
			return state, false
		}
		policies, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: &name, MaxItems: aws.Int32(1000)})
		if err != nil || policies == nil || policies.IsTruncated || policies.Marker != nil || len(policies.PolicyNames) > 10 {
			return state, false
		}
		state.RolePolicies[name] = nil
		for _, policy := range policies.PolicyNames {
			out, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: &name, PolicyName: &policy})
			if err != nil || out == nil || aws.ToString(out.RoleName) != name || aws.ToString(out.PolicyName) != policy {
				return state, false
			}
			text, err := url.QueryUnescape(aws.ToString(out.PolicyDocument))
			if err != nil {
				return state, false
			}
			state.RolePolicies[name] = append(state.RolePolicies[name], knownPolicy{policy, text})
		}
	}
	return state, true
}

// Own only independently proposed absent names. Unknown key allocations are
// reconciled under that exact owned user, not a name received from the server.
func cleanupRawNames(ctx context.Context, admin *iam.Client, user, role string) bool {
	passed := true
	rolePolicies, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: &role, MaxItems: aws.Int32(1000)})
	if err == nil && rolePolicies != nil && !rolePolicies.IsTruncated && rolePolicies.Marker == nil && len(rolePolicies.PolicyNames) <= 10 {
		for _, policy := range rolePolicies.PolicyNames {
			if policy != "read" && policy != "other" {
				passed = false
				continue
			}
			_, err = admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: &role, PolicyName: &policy})
			passed = (err == nil || errorCode(err, "NoSuchEntity")) && passed
		}
	} else if !errorCode(err, "NoSuchEntity") {
		passed = false
	}
	_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: &role})
	passed = (err == nil || errorCode(err, "NoSuchEntity")) && passed
	_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: &role})
	passed = errorCode(err, "NoSuchEntity") && passed
	policies, err := admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: &user, MaxItems: aws.Int32(1000)})
	if err == nil && policies != nil && !policies.IsTruncated && policies.Marker == nil && len(policies.PolicyNames) <= 10 {
		for _, policy := range policies.PolicyNames {
			if policy != "read" && policy != "other" {
				passed = false
				continue
			}
			_, err = admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: &user, PolicyName: &policy})
			passed = (err == nil || errorCode(err, "NoSuchEntity")) && passed
		}
	} else if !errorCode(err, "NoSuchEntity") {
		passed = false
	}
	keys, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user, MaxItems: aws.Int32(1000)})
	if err == nil && keys != nil && !keys.IsTruncated && keys.Marker == nil && len(keys.AccessKeyMetadata) <= 2 {
		for _, key := range keys.AccessKeyMetadata {
			if aws.ToString(key.UserName) != user || len(aws.ToString(key.AccessKeyId)) != 20 || strings.Trim(aws.ToString(key.AccessKeyId), "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" || !validCreateDate(key.CreateDate) || (key.Status != iamtypes.StatusTypeActive && key.Status != iamtypes.StatusTypeInactive) {
				passed = false
				continue
			}
			_, err = admin.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: &user, AccessKeyId: key.AccessKeyId})
			passed = (err == nil || errorCode(err, "NoSuchEntity")) && passed
		}
	} else if !errorCode(err, "NoSuchEntity") {
		passed = false
	}
	_, err = admin.DeleteUser(ctx, &iam.DeleteUserInput{UserName: &user})
	passed = (err == nil || errorCode(err, "NoSuchEntity")) && passed
	_, err = admin.GetUser(ctx, &iam.GetUserInput{UserName: &user})
	return errorCode(err, "NoSuchEntity") && passed
}

type rawTransportLab struct {
	admin     *iam.Client
	client    *http.Client
	bootstrap aws.Credentials
	bundle    Bundle
	method    string
}

func (lab rawTransportLab) request(ctx context.Context, action string, params url.Values, credentials aws.Credentials) (rawQueryResult, bool) {
	if lab.method != "GET" && lab.method != "POST" {
		return rawQueryResult{}, false
	}
	service, endpoint, version := "iam", lab.bundle.IAMEndpoint, "2010-05-08"
	if action == "AssumeRole" || action == "GetCallerIdentity" {
		service, endpoint, version = "sts", lab.bundle.STSEndpoint, "2011-06-15"
	}
	params = cloneQuery(params)
	params.Set("Action", action)
	params.Set("Version", version)
	started := time.Now()
	data, status, id, ok := signedQuery(ctx, lab.client, credentials, endpoint, lab.bundle.Region, service, lab.method, params)
	finished := time.Now()
	if !ok || status != 200 {
		return rawQueryResult{}, false
	}
	result, valid := decodeRawResult(data, service, action, id)
	result.Started, result.Finished = started, finished
	return result, valid
}

func cloneQuery(params url.Values) url.Values {
	out := url.Values{}
	for key, values := range params {
		out[key] = append([]string(nil), values...)
	}
	return out
}

// Each operation has a signed negative control using otherwise-valid fields,
// with full before/after state and actual source/session identity preservation.
func (lab rawTransportLab) negative(ctx context.Context, action string, params url.Values, credentials aws.Credentials) bool {
	before, ok := readRawState(ctx, lab.admin, lab.bundle.Account)
	if !ok {
		return false
	}
	identity, identityOK := lab.request(ctx, "GetCallerIdentity", url.Values{}, credentials)
	if !identityOK || aws.ToString(identity.Account) != lab.bundle.Account || aws.ToString(identity.UserId) == "" || aws.ToString(identity.Arn) == "" {
		return false
	}
	originalCredentials := credentials
	service, endpoint, version, code, status := "iam", lab.bundle.IAMEndpoint, "2010-05-08", "ValidationError", 400
	if action == "AssumeRole" || action == "GetCallerIdentity" {
		service, endpoint, version = "sts", lab.bundle.STSEndpoint, "2011-06-15"
	}
	params = cloneQuery(params)
	params.Set("Action", action)
	params.Set("Version", version)
	if action == "GetCallerIdentity" {
		credentials.SecretAccessKey += "-invalid"
		code, status = "SignatureDoesNotMatch", 403
	} else {
		params.Set("UnsupportedRawField", "reject")
	}
	data, actual, id, signed := signedQuery(ctx, lab.client, credentials, endpoint, lab.bundle.Region, service, lab.method, params)
	after, preserved := readRawState(ctx, lab.admin, lab.bundle.Account)
	still, identityPreserved := lab.request(ctx, "GetCallerIdentity", url.Values{}, originalCredentials)
	return signed && actual == status && queryErrorEnvelope(data, service, status, code, id) && preserved && reflect.DeepEqual(before, after) && identityPreserved &&
		aws.ToString(still.Account) == aws.ToString(identity.Account) && aws.ToString(still.UserId) == aws.ToString(identity.UserId) && aws.ToString(still.Arn) == aws.ToString(identity.Arn)
}

func checkRawQueryTransports(ctx context.Context, admin *iam.Client, client *http.Client, bootstrap aws.Credentials, bundle Bundle, prefix string) bool {
	if admin == nil || client == nil || prefix == "" || len(prefix) > 40 {
		return false
	}
	for _, method := range []string{"GET", "POST"} {
		lab := rawTransportLab{admin, client, bootstrap, bundle, method}
		if !lab.lifecycle(ctx, prefix+"-"+strings.ToLower(method)) {
			return false
		}
	}
	return true
}

func (lab rawTransportLab) lifecycle(ctx context.Context, prefix string) (passed bool) {
	user, role := prefix+"-user", prefix+"-role"
	baseline, ok := readRawState(ctx, lab.admin, lab.bundle.Account)
	if !ok {
		return false
	}
	_, err := lab.admin.GetUser(ctx, &iam.GetUserInput{UserName: &user})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	_, err = lab.admin.GetRole(ctx, &iam.GetRoleInput{RoleName: &role})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cleaned := cleanupRawNames(clean, lab.admin, user, role)
		final, ok := readRawState(clean, lab.admin, lab.bundle.Account)
		passed = cleaned && ok && reflect.DeepEqual(baseline, final) && passed
	}()
	path := "/"
	var description *string
	duration := int32(3600)
	if lab.method == "GET" {
		path = "/raw/" + prefix + "/!~+,&<>\"'/"
		description = aws.String("raw & <description>")
		duration = 7200
	}
	userARN := "arn:aws:iam::" + lab.bundle.Account + ":user" + path + user
	roleARN := "arn:aws:iam::" + lab.bundle.Account + ":role" + path + role
	userPolicy := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iam:GetUser","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey","sts:AssumeRole"],"Resource":[` + strconv.Quote(userARN) + `,` + strconv.Quote(roleARN) + `]}}`
	rolePolicy := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":` + strconv.Quote(roleARN) + `}}`
	trust := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":` + strconv.Quote(userARN) + `}}}`
	source := lab.bootstrap
	// Verification is separate from error admission and cannot treat an SDK or
	// transport failure as a successful raw operation.
	completed := map[string]bool{}
	call := func(action string, params url.Values, credentials aws.Credentials, verify func(rawQueryResult) bool) bool {
		if !lab.negative(ctx, action, params, credentials) {
			return false
		}
		result, ok := lab.request(ctx, action, params, credentials)
		valid := ok && verify(result)
		if valid {
			completed[action] = true
		}
		return valid
	}
	createUser := url.Values{"UserName": {user}}
	if path != "/" {
		createUser.Set("Path", path)
	}
	var knownUser *iamtypes.User
	if !call("CreateUser", createUser, source, func(r rawQueryResult) bool {
		knownUser = r.User
		return userFields(r.User, user, path, lab.bundle.Account) && userPreserved(ctx, lab.admin, r.User)
	}) {
		return false
	}
	if !call("GetUser", url.Values{"UserName": {user}}, source, func(r rawQueryResult) bool { return sameUserFields(r.User, knownUser) }) {
		return false
	}
	state, ok := readRawState(ctx, lab.admin, lab.bundle.Account)
	if !ok {
		return false
	}
	if !lab.pages(ctx, "ListUsers", url.Values{"PathPrefix": {"/"}}, source, rawQueryResult{Users: state.Users}, call) {
		return false
	}
	keys := []*iamtypes.AccessKey{}
	for range 2 {
		params, signer := url.Values{"UserName": {user}}, source
		if len(keys) == 1 {
			if !call("PutUserPolicy", url.Values{"UserName": {user}, "PolicyName": {"read"}, "PolicyDocument": {userPolicy}}, source, func(rawQueryResult) bool {
				return userPoliciesPreserved(ctx, lab.admin, user, []knownPolicy{{"read", userPolicy}})
			}) {
				return false
			}
			params = url.Values{}
			signer = aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
		}
		if !call("CreateAccessKey", params, signer, func(r rawQueryResult) bool {
			if !accessKeyFields(r.AccessKey, user) {
				return false
			}
			for _, old := range keys {
				if aws.ToString(old.AccessKeyId) == aws.ToString(r.AccessKey.AccessKeyId) || aws.ToString(old.SecretAccessKey) == aws.ToString(r.AccessKey.SecretAccessKey) {
					return false
				}
			}
			keys = append(keys, r.AccessKey)
			got, e := lab.admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user})
			issued := aws.Credentials{AccessKeyID: aws.ToString(r.AccessKey.AccessKeyId), SecretAccessKey: aws.ToString(r.AccessKey.SecretAccessKey)}
			identity, usable := lab.request(ctx, "GetCallerIdentity", url.Values{}, issued)
			return e == nil && keyListFields(got, rawKnownKeys(keys)) && usable &&
				callerIdentityFields(&sts.GetCallerIdentityOutput{Account: identity.Account, UserId: identity.UserId, Arn: identity.Arn}, lab.bundle.Account, aws.ToString(knownUser.UserId), userARN)
		}) {
			return false
		}
	}
	key := keys[0]
	sourceUser := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKeyId), SecretAccessKey: aws.ToString(key.SecretAccessKey)}
	if result, ok := lab.request(ctx, "GetUser", url.Values{}, sourceUser); !ok || !sameUserFields(result.User, knownUser) {
		return false
	}
	keyList, err := lab.admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user})
	if err != nil || keyList == nil {
		return false
	}
	if !lab.pages(ctx, "ListAccessKeys", url.Values{"UserName": {user}}, source, rawQueryResult{Keys: keyList.AccessKeyMetadata}, call) {
		return false
	}
	if !lab.pages(ctx, "ListAccessKeys", url.Values{}, sourceUser, rawQueryResult{Keys: keyList.AccessKeyMetadata}, call) {
		return false
	}
	if !call("UpdateAccessKey", url.Values{"AccessKeyId": {sourceUser.AccessKeyID}, "Status": {"Inactive"}}, sourceUser, func(rawQueryResult) bool {
		copyKey := *key
		copyKey.Status = iamtypes.StatusTypeInactive
		listed, e := lab.admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user})
		data, status, id, signed := signedQuery(ctx, lab.client, sourceUser, lab.bundle.STSEndpoint, lab.bundle.Region, "sts", lab.method, url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}})
		return e == nil && keyListFields(listed, rawKnownKeys([]*iamtypes.AccessKey{&copyKey, keys[1]})) && signed && status == 403 && queryErrorEnvelope(data, "sts", status, "UnrecognizedClientException", id)
	}) {
		return false
	}
	if !call("UpdateAccessKey", url.Values{"UserName": {user}, "AccessKeyId": {sourceUser.AccessKeyID}, "Status": {"Active"}}, source, func(rawQueryResult) bool {
		if !keysPreserved(ctx, lab.admin, user, rawKnownKeys(keys)) {
			return false
		}
		result, valid := lab.request(ctx, "GetUser", url.Values{}, sourceUser)
		return valid && sameUserFields(result.User, knownUser)
	}) {
		return false
	}
	_, err = lab.admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: &user, PolicyName: aws.String("other"), PolicyDocument: &userPolicy})
	if err != nil {
		return false
	}
	if !call("GetUserPolicy", url.Values{"UserName": {user}, "PolicyName": {"read"}}, source, func(r rawQueryResult) bool {
		return userPolicyFields(&iam.GetUserPolicyOutput{UserName: r.UserName, PolicyName: r.PolicyName, PolicyDocument: r.PolicyDocument}, user, "read", userPolicy)
	}) {
		return false
	}
	if !lab.pages(ctx, "ListUserPolicies", url.Values{"UserName": {user}}, source, rawQueryResult{PolicyNames: []string{"other", "read"}}, call) {
		return false
	}
	createRole := url.Values{"RoleName": {role}, "AssumeRolePolicyDocument": {trust}}
	if path != "/" {
		createRole.Set("Path", path)
		createRole.Set("Description", *description)
		createRole.Set("MaxSessionDuration", "7200")
	}
	var knownRole *iamtypes.Role
	if !call("CreateRole", createRole, source, func(r rawQueryResult) bool {
		knownRole = r.Role
		return roleFields(r.Role, role, path, lab.bundle.Account, trust, duration, description) && rolePreserved(ctx, lab.admin, r.Role, trust)
	}) {
		return false
	}
	if !call("GetRole", url.Values{"RoleName": {role}}, source, func(r rawQueryResult) bool { return sameRoleFields(r.Role, knownRole) }) {
		return false
	}
	state, ok = readRawState(ctx, lab.admin, lab.bundle.Account)
	if !ok {
		return false
	}
	if !lab.pages(ctx, "ListRoles", url.Values{"PathPrefix": {"/"}}, source, rawQueryResult{Roles: state.Roles}, call) {
		return false
	}
	if !call("PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}, "PolicyDocument": {rolePolicy}}, source, func(rawQueryResult) bool {
		return rolePoliciesPreserved(ctx, lab.admin, role, []knownPolicy{{"read", rolePolicy}})
	}) {
		return false
	}
	_, err = lab.admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: &role, PolicyName: aws.String("other"), PolicyDocument: &rolePolicy})
	if err != nil {
		return false
	}
	if !call("GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, source, func(r rawQueryResult) bool {
		return rolePolicyFields(&iam.GetRolePolicyOutput{RoleName: r.RoleName, PolicyName: r.PolicyName, PolicyDocument: r.PolicyDocument}, role, "read", rolePolicy)
	}) {
		return false
	}
	if !lab.pages(ctx, "ListRolePolicies", url.Values{"RoleName": {role}}, source, rawQueryResult{PolicyNames: []string{"other", "read"}}, call) {
		return false
	}
	trust = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::` + lab.bundle.Account + `:root"},"Condition":{"StringEquals":{"sts:ExternalId":"raw-external"}}}}`
	if !call("UpdateAssumeRolePolicy", url.Values{"RoleName": {role}, "PolicyDocument": {trust}}, source, func(rawQueryResult) bool { return rolePreserved(ctx, lab.admin, knownRole, trust) }) {
		return false
	}
	assume := url.Values{"RoleArn": {roleARN}, "RoleSessionName": {"raw-session"}, "ExternalId": {"raw-external"}}
	lifetime := int32(3600)
	if lab.method == "GET" {
		assume.Set("DurationSeconds", "900")
		lifetime = 900
	}
	var session *sts.AssumeRoleOutput
	if !call("AssumeRole", assume, sourceUser, func(r rawQueryResult) bool {
		//lint:ignore SA1019 M1 explicitly requires the approved legacy wire field.
		session = &sts.AssumeRoleOutput{Credentials: r.Credentials, AssumedRoleUser: r.AssumedRoleUser, PackedPolicySize: r.PackedPolicySize}
		return sessionFields(session, lab.bundle.Account, role, aws.ToString(knownRole.RoleId), "raw-session", lifetime, r.Started, r.Finished)
	}) {
		return false
	}
	held := aws.Credentials{AccessKeyID: aws.ToString(session.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(session.Credentials.SecretAccessKey), SessionToken: aws.ToString(session.Credentials.SessionToken)}
	if !call("GetCallerIdentity", url.Values{}, held, func(r rawQueryResult) bool {
		return callerIdentityFields(&sts.GetCallerIdentityOutput{Account: r.Account, UserId: r.UserId, Arn: r.Arn}, lab.bundle.Account, aws.ToString(knownRole.RoleId)+":raw-session", "arn:aws:sts::"+lab.bundle.Account+":assumed-role/"+role+"/raw-session")
	}) {
		return false
	}
	if r, ok := lab.request(ctx, "GetRole", url.Values{"RoleName": {role}}, held); !ok || !roleStateFields(r.Role, knownRole, trust) {
		return false
	}
	for _, spec := range []struct{ action, target, field, text string }{{"DeleteRolePolicy", role, "RoleName", rolePolicy}, {"DeleteUserPolicy", user, "UserName", userPolicy}} {
		if !call(spec.action, url.Values{spec.field: {spec.target}, "PolicyName": {"read"}}, source, func(rawQueryResult) bool {
			if spec.field == "RoleName" {
				return rolePoliciesPreserved(ctx, lab.admin, role, []knownPolicy{{"other", spec.text}})
			}
			return userPoliciesPreserved(ctx, lab.admin, user, []knownPolicy{{"other", spec.text}})
		}) {
			return false
		}
	}
	_, err = lab.admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: &role, PolicyName: aws.String("other")})
	if err != nil {
		return false
	}
	if result, ok := lab.request(ctx, "ListRolePolicies", url.Values{"RoleName": {role}}, source); !ok || len(result.PolicyNames) != 0 || result.IsTruncated || result.Marker != nil {
		return false
	}
	for index, allocated := range keys {
		params, signer := url.Values{"UserName": {user}, "AccessKeyId": {aws.ToString(allocated.AccessKeyId)}}, source
		if index == 0 {
			params.Del("UserName")
			signer = sourceUser
		}
		if !call("DeleteAccessKey", params, signer, func(rawQueryResult) bool {
			got, e := lab.admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user})
			if e != nil || !keyListFields(got, rawKnownKeys(keys[index+1:])) {
				return false
			}
			deleted := aws.Credentials{AccessKeyID: aws.ToString(allocated.AccessKeyId), SecretAccessKey: aws.ToString(allocated.SecretAccessKey)}
			data, status, id, signed := signedQuery(ctx, lab.client, deleted, lab.bundle.STSEndpoint, lab.bundle.Region, "sts", lab.method, url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}})
			return signed && status == 403 && queryErrorEnvelope(data, "sts", status, "UnrecognizedClientException", id)
		}) {
			return false
		}
	}
	_, err = lab.admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: &user, PolicyName: aws.String("other")})
	if err != nil {
		return false
	}
	for _, spec := range []struct{ action, field, target string }{{"ListUserPolicies", "UserName", user}} {
		result, ok := lab.request(ctx, spec.action, url.Values{spec.field: {spec.target}}, source)
		if !ok || len(result.PolicyNames) != 0 || result.IsTruncated || result.Marker != nil {
			return false
		}
	}
	if result, ok := lab.request(ctx, "ListAccessKeys", url.Values{"UserName": {user}}, source); !ok || len(result.Keys) != 0 || result.IsTruncated || result.Marker != nil {
		return false
	}
	if !call("DeleteRole", url.Values{"RoleName": {role}}, source, func(rawQueryResult) bool {
		_, e := lab.admin.GetRole(ctx, &iam.GetRoleInput{RoleName: &role})
		data, status, id, signed := signedQuery(ctx, lab.client, held, lab.bundle.STSEndpoint, lab.bundle.Region, "sts", lab.method, url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}})
		return errorCode(e, "NoSuchEntity") && signed && status == 403 && queryErrorEnvelope(data, "sts", status, "UnrecognizedClientException", id)
	}) {
		return false
	}
	if !call("DeleteUser", url.Values{"UserName": {user}}, source, func(rawQueryResult) bool {
		_, e := lab.admin.GetUser(ctx, &iam.GetUserInput{UserName: &user})
		return errorCode(e, "NoSuchEntity")
	}) {
		return false
	}
	return len(completed) == 23
}

// All five list families forward opaque markers in the same raw method, check
// every complete member against independent SDK state, and also observe an empty
// page/default-size result. The walk is bounded by known membership, not response.
func (lab rawTransportLab) pages(ctx context.Context, action string, params url.Values, credentials aws.Credentials, want rawQueryResult, call func(string, url.Values, aws.Credentials, func(rawQueryResult) bool) bool) bool {
	count := len(want.Users) + len(want.Roles) + len(want.Keys) + len(want.PolicyNames)
	if count < 1 || count > 100 {
		return false
	}
	params = cloneQuery(params)
	params.Set("MaxItems", "1")
	var marker *string
	matches := func(result rawQueryResult, index int) bool {
		if result.IsTruncated != (index+1 < count) || (result.Marker != nil) != (index+1 < count) || (result.Marker != nil && (aws.ToString(result.Marker) == "" || aws.ToString(result.Marker) == aws.ToString(marker))) {
			return false
		}
		switch action {
		case "ListUsers":
			return len(result.Users) == 1 && sameUserFields(&result.Users[0], &want.Users[index])
		case "ListRoles":
			return len(result.Roles) == 1 && sameRoleFields(&result.Roles[0], &want.Roles[index])
		case "ListAccessKeys":
			return len(result.Keys) == 1 && reflect.DeepEqual(result.Keys[0], want.Keys[index])
		default:
			return len(result.PolicyNames) == 1 && result.PolicyNames[0] == want.PolicyNames[index]
		}
	}
	for index := 0; index < count; index++ {
		if marker != nil {
			params.Set("Marker", *marker)
		}
		if !call(action, params, credentials, func(result rawQueryResult) bool {
			if !matches(result, index) {
				return false
			}
			marker = result.Marker
			return true
		}) {
			return false
		}
	}
	// A separate unmatched prefix checks empty user/role pages. Target-bound
	// lists omit page size on their complete known collection; empty collections
	// are checked after public deletions below.
	params.Del("Marker")
	params.Del("MaxItems")
	if action == "ListUsers" || action == "ListRoles" {
		params.Set("PathPrefix", "/raw-empty/"+params.Get("PathPrefix")+"/")
	}
	result, ok := lab.request(ctx, action, params, credentials)
	if !ok || result.IsTruncated || result.Marker != nil {
		return false
	}
	switch action {
	case "ListUsers":
		return len(result.Users) == 0
	case "ListRoles":
		return len(result.Roles) == 0
	case "ListAccessKeys":
		return reflect.DeepEqual(result.Keys, want.Keys)
	default:
		return reflect.DeepEqual(result.PolicyNames, want.PolicyNames)
	}
}

func rawKnownKeys(keys []*iamtypes.AccessKey) []knownKey {
	result := make([]knownKey, 0, len(keys))
	for _, key := range keys {
		result = append(result, knownKey{key, key.Status})
	}
	return result
}
