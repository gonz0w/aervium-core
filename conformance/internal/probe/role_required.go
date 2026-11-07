// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Raw signed requests let required-field omissions reach Core even when the SDK
// rejects them locally. Public inventory reads include the exact trust text.
func checkRequiredRoleInputs(ctx context.Context, admin *iam.Client, client *http.Client,
	bootstrap, issuer aws.Credentials, bundle Bundle, original []types.Role, name, trust string) (passed bool) {
	if len(original) != 2 || client == nil {
		return false
	}
	initial, err := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
	if err != nil || !rolePageFields(initial, original) {
		return false
	}
	_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// Own only the proven-absent proposed creation name, including a rejected
	// write whose response is lost. Never delete a name learned from a response.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := admin.DeleteRole(clean, &iam.DeleteRoleInput{RoleName: aws.String(name)})
		if err != nil && !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		_, err = admin.GetRole(clean, &iam.GetRoleInput{RoleName: aws.String(name)})
		if !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		restored, err := admin.ListRoles(clean, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(restored, original) {
			passed = false
		}
	}()
	for _, operation := range []struct {
		service, action string
		valid           url.Values
		required        []string
	}{
		{"iam", "CreateRole", url.Values{"RoleName": {name}, "AssumeRolePolicyDocument": {trust}}, []string{"RoleName", "AssumeRolePolicyDocument"}},
		{"iam", "GetRole", url.Values{"RoleName": {aws.ToString(original[1].RoleName)}}, []string{"RoleName"}},
		{"iam", "DeleteRole", url.Values{"RoleName": {aws.ToString(original[1].RoleName)}}, []string{"RoleName"}},
		{"iam", "UpdateAssumeRolePolicy", url.Values{"RoleName": {aws.ToString(original[1].RoleName)}, "PolicyDocument": {trust}}, []string{"RoleName", "PolicyDocument"}},
		{"sts", "AssumeRole", url.Values{"RoleArn": {aws.ToString(original[1].Arn)}, "RoleSessionName": {"required-session"}}, []string{"RoleArn", "RoleSessionName"}},
	} {
		endpoint, credentials, version := bundle.IAMEndpoint, bootstrap, "2010-05-08"
		if operation.service == "sts" {
			endpoint, credentials, version = bundle.STSEndpoint, issuer, "2011-06-15"
		}
		for _, field := range operation.required {
			for _, empty := range []bool{false, true} {
				parameters := url.Values{"Action": {operation.action}, "Version": {version}}
				for key, values := range operation.valid {
					parameters[key] = append([]string(nil), values...)
				}
				if empty {
					parameters.Set(field, "")
				} else {
					parameters.Del(field)
				}
				data, status, id, ok := signedQuery(ctx, client, credentials, endpoint, bundle.Region, operation.service, "POST", parameters)
				if !ok || status != http.StatusBadRequest || !queryErrorEnvelope(data, operation.service, status, "ValidationError", id) {
					return false
				}
				unchanged, err := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
				if err != nil || !rolePageFields(unchanged, original) {
					return false
				}
			}
		}
	}
	return true
}

// Model-bound rejections reach the STS wire independently of SDK validation.
// Only positive controls allocate sessions; the outer role/process owns them.
func checkSessionInputBoundaries(ctx context.Context, admin, retained *iam.Client, issuer, identity *sts.Client,
	makeIAM func(aws.Credentials) *iam.Client, makeSTS func(aws.Credentials) *sts.Client, client *http.Client,
	source, held aws.Credentials, bundle Bundle, user types.User, key *types.AccessKey,
	roles []types.Role, original []knownPolicy, retainedName string) (passed bool) {
	if admin == nil || retained == nil || issuer == nil || identity == nil || makeIAM == nil || makeSTS == nil || client == nil ||
		bundle.Account == "" || retainedName == "" || aws.ToString(user.UserName) == "" || len(roles) != 2 || len(original) != 2 ||
		original[0].name != "read" || original[1].name != "second" ||
		!userFields(&user, aws.ToString(user.UserName), aws.ToString(user.Path), bundle.Account) ||
		!accessKeyFields(key, aws.ToString(user.UserName)) || key.Status != types.StatusTypeActive ||
		source.AccessKeyID != aws.ToString(key.AccessKeyId) || source.SecretAccessKey != aws.ToString(key.SecretAccessKey) || source.SessionToken != "" ||
		len(held.AccessKeyID) != 20 || len(held.SecretAccessKey) != 40 || len(held.SessionToken) < 40 || held.AccessKeyID == source.AccessKeyID ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) || aws.ToInt32(roles[1].MaxSessionDuration) != 7200 {
		return false
	}
	for _, known := range roles {
		trust, err := url.QueryUnescape(aws.ToString(known.AssumeRolePolicyDocument))
		if err != nil || !json.Valid([]byte(trust)) || aws.ToString(known.RoleName) == "" ||
			!roleFields(&known, aws.ToString(known.RoleName), aws.ToString(known.Path), bundle.Account, trust, aws.ToInt32(known.MaxSessionDuration), known.Description) {
			return false
		}
	}
	quoted, _ := json.Marshal(aws.ToString(user.Arn))
	direct := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":` + string(quoted) + `}}}`
	trust, err := url.QueryUnescape(aws.ToString(roles[1].AssumeRolePolicyDocument))
	if err != nil || trust != direct {
		return false
	}
	quoted, _ = json.Marshal(aws.ToString(roles[1].Arn))
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":` + string(quoted) + `}}`
	for _, policy := range original {
		if strings.TrimSpace(policy.text) != read || len(policy.text) > policyDocumentMax {
			return false
		}
	}
	role, arn := aws.ToString(roles[1].RoleName), aws.ToString(roles[1].Arn)
	preserved := func(check context.Context) bool {
		if !roleInputsPreserved(check, admin, retained, roles, original) || !userPreserved(check, admin, &user) ||
			!keysPreserved(check, admin, aws.ToString(user.UserName), []knownKey{{key, types.StatusTypeActive}}) ||
			!userPoliciesPreserved(check, admin, aws.ToString(user.UserName), nil) {
			return false
		}
		got, err := issuer.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		if err != nil || !callerIdentityFields(got, bundle.Account, aws.ToString(user.UserId), aws.ToString(user.Arn)) {
			return false
		}
		got, err = identity.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		return err == nil && callerIdentityFields(got, bundle.Account, aws.ToString(roles[1].RoleId)+":"+retainedName, "arn:aws:sts::"+bundle.Account+":assumed-role/"+role+"/"+retainedName)
	}
	type control struct {
		field, value, code string
		status             int
	}
	var controls []control
	for _, v := range []string{"a", strings.Repeat("a", 65), "bad name", "bad/name", "éé", "a\x00"} {
		controls = append(controls, control{"RoleSessionName", v, "ValidationError", 400})
	}
	for _, v := range []string{"", "a", strings.Repeat("x", 1225), "bad value", "bad!value", "éé", "a\x00"} {
		controls = append(controls, control{"ExternalId", v, "ValidationError", 400})
	}
	for _, v := range []string{"", "899", "7201", "43201", "0", "-1", "abc", "900.0", "900 ", "999999999999999999999"} {
		controls = append(controls, control{"DurationSeconds", v, "ValidationError", 400})
	}
	for _, v := range []string{strings.Repeat("x", 19), strings.Repeat("x", 2049), aws.ToString(user.Arn), "arn:aws:iam::999999999999:role/absent", "arn:aws-cn:iam::" + bundle.Account + ":role/absent", "arn:aws:iam::bad:role/absent"} {
		controls = append(controls, control{"RoleArn", v, "ValidationError", 400})
	}
	for _, v := range []string{"arn:aws:iam::" + bundle.Account + ":role/a", "arn:aws:iam::" + bundle.Account + ":role/" + strings.Repeat("z", 64), "arn:aws:iam::" + bundle.Account + ":role/" + strings.Repeat("q", 510) + "/a"} {
		for _, known := range roles {
			if v == aws.ToString(known.Arn) {
				return false
			}
		}
		controls = append(controls, control{"RoleArn", v, "NoSuchEntity", 404})
	}
	if !preserved(ctx) {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !preserved(clean) {
			passed = false
		}
	}()
	names := []string{"a_", strings.Repeat("a", 54) + "_+=,.@-XYZ", strings.Repeat("a", 54) + "_+=,.@-XYZ"}
	external := []string{"z_", strings.Repeat("x", 1209) + "AZaz09_+=,.@:/-", ""}
	durations := []int32{3600, 900, 7200}
	seen := []aws.Credentials{source, held}
	for index, name := range names {
		input := &sts.AssumeRoleInput{RoleArn: aws.String(arn), RoleSessionName: aws.String(name)}
		if index != 0 {
			input.DurationSeconds = aws.Int32(durations[index])
		}
		if index != 2 {
			input.ExternalId = aws.String(external[index])
		}
		started := time.Now()
		out, err := issuer.AssumeRole(ctx, input)
		finished := time.Now()
		if err != nil || !sessionFields(out, bundle.Account, role, aws.ToString(roles[1].RoleId), name, durations[index], started, finished) {
			return false
		}
		fresh := aws.Credentials{AccessKeyID: aws.ToString(out.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(out.Credentials.SecretAccessKey), SessionToken: aws.ToString(out.Credentials.SessionToken)}
		for _, old := range seen {
			if fresh.AccessKeyID == old.AccessKeyID || fresh.SecretAccessKey == old.SecretAccessKey || old.SessionToken != "" && fresh.SessionToken == old.SessionToken {
				return false
			}
		}
		seen = append(seen, fresh)
		freshIAM, freshSTS := makeIAM(fresh), makeSTS(fresh)
		if freshIAM == nil || freshSTS == nil {
			return false
		}
		got, e := freshSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if e != nil || !callerIdentityFields(got, bundle.Account, aws.ToString(roles[1].RoleId)+":"+name, "arn:aws:sts::"+bundle.Account+":assumed-role/"+role+"/"+name) {
			return false
		}
		gotRole, e := freshIAM.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(role)})
		if e != nil || gotRole == nil || !sameRoleFields(gotRole.Role, &roles[1]) || !preserved(ctx) {
			return false
		}
	}
	for _, control := range controls {
		params := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {arn}, "RoleSessionName": {"input-session"}, "DurationSeconds": {"900"}}
		params.Set(control.field, control.value)
		data, status, id, signed := signedQuery(ctx, client, source, bundle.STSEndpoint, bundle.Region, "sts", "POST", params)
		if !signed || status != control.status || !queryErrorEnvelope(data, "sts", status, control.code, id) || !preserved(ctx) {
			return false
		}
	}
	return true
}
