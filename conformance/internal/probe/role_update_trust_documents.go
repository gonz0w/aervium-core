// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const trustReplacementAbsent = "_trust-replace-absent"

func checkUpdateTrustDocuments(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) bool {
	if client == nil || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	return checkUpdateTrustLifecycle(ctx, admin, session, roles, original, trust) &&
		checkUpdateTrustRejections(ctx, admin, session, client, bootstrap, issued, bundle, roles, original, trust) &&
		checkUpdateTrustQuota(ctx, admin, session, client, bootstrap, issued, bundle, roles, original, trust)
}

func trustReplacementSetup(roles []types.Role, original []knownPolicy, trust string) bool {
	if len(roles) != 2 || len(original) != 2 || original[0].name >= original[1].name {
		return false
	}
	for _, role := range roles {
		if strings.EqualFold(aws.ToString(role.RoleName), trustReplacementAbsent) {
			return false
		}
	}
	decoded, err := url.QueryUnescape(aws.ToString(roles[1].AssumeRolePolicyDocument))
	return err == nil && decoded == trust
}

// Restore only the intentionally replaced probe-owned reader, using independently
// supplied original text. Even a failed restoration must check public state.
func replacedTrustRestored(ctx context.Context, admin, session *iam.Client,
	roles []types.Role, original []knownPolicy, trust string) bool {
	_, err := admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{
		RoleName: roles[1].RoleName, PolicyDocument: aws.String(trust),
	})
	preserved := roleInputsPreserved(ctx, admin, session, roles, original)
	return err == nil && preserved
}

func checkUpdateTrustLifecycle(ctx context.Context, admin, session *iam.Client,
	roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || session == nil || !trustReplacementSetup(roles, original, trust) {
		return false
	}
	documents, _, ok := policyDocuments(trust)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	// Register restoration before the first write, including ambiguous responses.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !replacedTrustRestored(clean, admin, session, roles, original, trust) {
			passed = false
		}
	}()
	for _, text := range documents {
		_, err := admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{
			RoleName: roles[1].RoleName, PolicyDocument: aws.String(text),
		})
		if err != nil {
			return false
		}
		expected := slices.Clone(roles)
		// Match the existing IAM response encoding, including percent-encoded spaces.
		expected[1].AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(text), "+", "%20"))
		if !roleInputsPreserved(ctx, admin, session, expected, original) ||
			!replacedTrustRestored(ctx, admin, session, roles, original, trust) {
			return false
		}
	}
	return true
}

// Rejected replacements are read-only assertions: never repair a mutation that
// should have failed. Exact two-role inventory proves the alternate target absent.
func checkUpdateTrustRejections(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) bool {
	if admin == nil || session == nil || client == nil || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" || !trustReplacementSetup(roles, original, trust) {
		return false
	}
	_, documents, ok := policyDocuments(trust)
	if !ok {
		return false
	}
	var requests []roleRejection
	for _, text := range documents {
		for target, name := range []string{aws.ToString(roles[1].RoleName), trustReplacementAbsent} {
			for caller, signer := range []aws.Credentials{bootstrap, issued} {
				code, status := "MalformedPolicyDocument", http.StatusBadRequest
				if target == 1 {
					code, status = "NoSuchEntity", http.StatusNotFound
				}
				if caller == 1 {
					code, status = "AccessDenied", http.StatusForbidden
				}
				params := url.Values{"Action": {"UpdateAssumeRolePolicy"}, "Version": {"2010-05-08"}, "RoleName": {name}, "PolicyDocument": {text}}
				requests = append(requests, roleRejection{signer, params, code, status})
			}
		}
	}
	return checkRoleRejections(ctx, admin, session, client, bundle, roles, original, requests)
}

const trustPolicyQuota = 2048

// Add only inert metadata to independently supplied trust. Count admitted raw
// characters, excluding the four supported whitespace characters, not bytes.
func trustQuotaDocuments(trust string) (near, at, over string, ok bool) {
	var root map[string]json.RawMessage
	if !utf8.ValidString(trust) || !strings.HasPrefix(trust, "{") ||
		json.Unmarshal([]byte(trust), &root) != nil || root == nil {
		return "", "", "", false
	}
	if _, exists := root["Id"]; exists {
		return "", "", "", false
	}
	size := 0
	for _, r := range trust {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		if r < 0x20 || r > 0xff {
			return "", "", "", false
		}
		size++
	}
	padding := trustPolicyQuota - size - 8
	if padding < 1 || utf8.RuneCountInString(trust)+8+padding+1+7 > policyDocumentMax {
		return "", "", "", false
	}
	withID := func(n int) string { return `{"Id":"` + strings.Repeat("é", n) + `",` + trust[1:] }
	return withID(padding - 1), withID(padding), withID(padding + 1), true
}

func checkUpdateTrustQuota(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || session == nil || client == nil || !trustReplacementSetup(roles, original, trust) ||
		original[0].name == "" || aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || issued.AccessKeyID == "" || issued.SecretAccessKey == "" ||
		issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	near, at, over, ok := trustQuotaDocuments(trust)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	// The known reader belongs to this isolated probe. Restore only its supplied
	// original trust after any attempted write, including rejected/lost responses.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !replacedTrustRestored(clean, admin, session, roles, original, trust) {
			passed = false
		}
	}()
	expected := func(text string) []types.Role {
		out := slices.Clone(roles)
		out[1].AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(text), "+", "%20"))
		return out
	}
	rejected := func(target string, current []types.Role, missing bool) bool {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "LimitExceeded", http.StatusConflict
			if missing {
				code, status = "NoSuchEntity", http.StatusNotFound
			}
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"UpdateAssumeRolePolicy"}, "Version": {"2010-05-08"}, "RoleName": {target}, "PolicyDocument": {over}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) ||
				!roleInputsPreserved(ctx, admin, session, current, original) {
				return false
			}
		}
		return true
	}
	role := aws.ToString(roles[1].RoleName)
	if !rejected(role, roles, false) {
		return false
	}
	for _, text := range []string{near, at, at, "\t\r\n " + at + "\n\t "} {
		_, err := admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: roles[1].RoleName, PolicyDocument: aws.String(text)})
		if err != nil || !roleInputsPreserved(ctx, admin, session, expected(text), original) {
			return false
		}
	}
	full := expected("\t\r\n " + at + "\n\t ")
	return rejected(role, full, false) && rejected(trustReplacementAbsent, full, true)
}

// Derive only from the canonical independently supplied direct-user grant.
// Duplicated bindings preserve authority; an ExternalId condition narrows it.
func trustGrammarDocuments(account, roleARN, roleName, trust string) (valid, invalid []string, ok bool) {
	if !strings.HasPrefix(roleARN, "arn:aws:iam::"+account+":role/") || roleName == "" {
		return nil, nil, false
	}
	var root struct {
		Statement struct{ Principal struct{ AWS string } }
	}
	if !utf8.ValidString(trust) || json.Unmarshal([]byte(trust), &root) != nil {
		return nil, nil, false
	}
	principal := root.Statement.Principal.AWS
	if trust != trustPolicy(principal) || !strings.HasPrefix(principal, "arn:aws:iam::"+account+":user/") ||
		len(principal) <= len("arn:aws:iam::"+account+":user/") || utf8.RuneCountInString(trust) > policyDocumentMax {
		return nil, nil, false
	}
	for _, r := range trust {
		if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
			return nil, nil, false
		}
	}
	quote := func(text string) string { out, _ := json.Marshal(text); return string(out) }
	entry := `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":` + quote(principal) + `}}`
	object := `{"Version":"2012-10-17","Statement":` + entry + `}`
	condition := `{"StringEquals":{"sts:ExternalId":["grammar-one","grammar-two"]}}`
	conditional := strings.Replace(object, `"Effect":`, `"Condition":`+condition+`,"Effect":`, 1)
	valid = []string{
		strings.Replace(strings.Replace(object, `"Version":`, `"Id":"grammar","Version":`, 1), `"Effect":`, `"Sid":"one","Effect":`, 1),
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":[` + quote(principal) + `,` + quote(principal) + `]}}}`,
		`{"Version":"2012-10-17","Statement":[` + entry + `,` + entry + `]}`,
		conditional, "\t\r\n " + conditional + "\n\t ",
	}
	foreign := "999999999999"
	if account == foreign {
		foreign = "888888888888"
	}
	invalid = []string{
		`{"Version":"2012-10-17","Statement":[]}`,
		strings.Replace(object, `"Version":`, `"Unknown":true,"Version":`, 1),
		strings.Replace(object, `"Version":`, `"Version":"2012-10-17","Version":`, 1),
		strings.Replace(object, `"Effect":`, `"Effect":"Deny","Effect":`, 1),
		strings.Replace(object, `"Effect":`, `"Resource":"*","Effect":`, 1),
		strings.Replace(object, `"Principal":`, `"NotPrincipal":`, 1),
		strings.Replace(object, `"sts:AssumeRole"`, `"sts:*"`, 1),
		strings.Replace(object, `"sts:AssumeRole"`, `["sts:AssumeRole",null]`, 1),
		strings.Replace(object, quote(principal), `[]`, 1),
		strings.Replace(object, quote(principal), `[`+quote(principal)+`,null]`, 1),
		strings.Replace(object, quote(principal), `"*"`, 1),
		strings.Replace(object, `"AWS":`+quote(principal), `"Service":"ec2.amazonaws.com"`, 1),
		strings.Replace(object, `"AWS":`+quote(principal), `"Federated":"accounts.google.com"`, 1),
		strings.Replace(object, quote(principal), quote("arn:aws:iam::"+foreign+":root"), 1),
		strings.Replace(object, quote(principal), quote(roleARN), 1),
		strings.Replace(object, quote(principal), quote("arn:aws:sts::"+account+":assumed-role/"+roleName+"/grammar"), 1),
		strings.Replace(conditional, `"StringEquals"`, `"StringLike"`, 1),
		strings.Replace(conditional, `"sts:ExternalId"`, `"aws:PrincipalArn"`, 1),
		strings.Replace(object, `"Effect":`, `"Condition":{},"Effect":`, 1),
		strings.Replace(conditional, `["grammar-one","grammar-two"]`, `["grammar-one",null]`, 1),
		strings.Replace(conditional, `["grammar-one","grammar-two"]`, `42`, 1),
		strings.Replace(conditional, `["grammar-one","grammar-two"]`, `"bad space"`, 1),
		strings.Replace(conditional, `["grammar-one","grammar-two"]`, `"a"`, 1),
		strings.Replace(object, `"Allow"`, `"allow"`, 1),
		strings.Replace(object, `"2012-10-17"`, `"2008-10-17"`, 1),
		strings.Replace(object, `"Effect":`, `"Sid":null,"Effect":`, 1),
		strings.Replace(object, `"Version":`, `"Id":null,"Version":`, 1),
	}
	for _, text := range append(append(slices.Clone(valid), invalid...), trust) {
		size := 0
		for _, r := range text {
			if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
				size++
			}
		}
		if size > trustPolicyQuota || utf8.RuneCountInString(text) > policyDocumentMax {
			return nil, nil, false
		}
	}
	return valid, invalid, true
}

func checkUpdateTrustGrammar(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || session == nil || client == nil || !trustReplacementSetup(roles, original, trust) ||
		original[0].name == "" || original[1].name == "" || aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || issued.AccessKeyID == "" || issued.SecretAccessKey == "" ||
		issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	valid, invalid, ok := trustGrammarDocuments(bundle.Account, aws.ToString(roles[1].Arn), aws.ToString(roles[1].RoleName), trust)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !replacedTrustRestored(clean, admin, session, roles, original, trust) {
			passed = false
		}
	}()
	current := slices.Clone(roles)
	for _, text := range valid {
		_, err := admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: roles[1].RoleName, PolicyDocument: aws.String(text)})
		current[1].AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(text), "+", "%20"))
		if err != nil || !roleInputsPreserved(ctx, admin, session, current, original) {
			return false
		}
	}
	for _, text := range invalid {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "MalformedPolicyDocument", http.StatusBadRequest
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"UpdateAssumeRolePolicy"}, "Version": {"2010-05-08"}, "RoleName": {aws.ToString(roles[1].RoleName)}, "PolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) || !roleInputsPreserved(ctx, admin, session, current, original) {
				return false
			}
		}
	}
	return true
}

// Exercise decisions separately from grammar admission; the known user has no
// identity policies, distinguishing direct grants from root delegation.
func checkTrustArrayAuthorization(ctx context.Context, admin, retained *iam.Client, issuer *sts.Client, client *http.Client,
	makeIAM func(aws.Credentials) *iam.Client, makeSTS func(aws.Credentials) *sts.Client,
	source, issued aws.Credentials, bundle Bundle, user types.User, roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || retained == nil || issuer == nil || client == nil || makeIAM == nil || makeSTS == nil ||
		bundle.Account == "" || aws.ToString(user.UserName) == "" || aws.ToString(user.Path) == "" ||
		!trustReplacementSetup(roles, original, trust) || original[0].name == "" || original[1].name == "" ||
		aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" || aws.ToString(roles[1].RoleId) == "" ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) ||
		source.AccessKeyID == "" || source.SecretAccessKey == "" || source.SessionToken != "" ||
		issued.AccessKeyID == "" || issued.SecretAccessKey == "" || issued.SessionToken == "" || source.AccessKeyID == issued.AccessKeyID ||
		!userFields(&user, aws.ToString(user.UserName), aws.ToString(user.Path), bundle.Account) || trust != trustPolicy(aws.ToString(user.Arn)) {
		return false
	}
	if _, _, ok := trustGrammarDocuments(bundle.Account, aws.ToString(roles[1].Arn), aws.ToString(roles[1].RoleName), trust); !ok {
		return false
	}
	preserved := func(read context.Context, expected []types.Role) bool {
		if !roleInputsPreserved(read, admin, retained, expected, original) {
			return false
		}
		got, err := admin.GetUser(read, &iam.GetUserInput{UserName: user.UserName})
		if err != nil || got == nil || !sameUserFields(got.User, &user) {
			return false
		}
		policies, err := admin.ListUserPolicies(read, &iam.ListUserPoliciesInput{UserName: user.UserName, MaxItems: aws.Int32(1000)})
		return err == nil && userPolicyListFields(policies, nil, false)
	}
	quote := func(text string) string { out, _ := json.Marshal(text); return string(out) }
	principal, root := quote(aws.ToString(user.Arn)), quote("arn:aws:iam::"+bundle.Account+":root")
	entry := func(principals string) string {
		return `{"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":` + principals + `}}`
	}
	allow := entry("[" + root + "," + principal + "]")
	condition := `"Condition":{"StringEquals":{"sts:ExternalId":["decision-one","decision-two"]}},`
	conditional := strings.Replace(entry(principal), `"Effect":`, condition+`"Effect":`, 1)
	deny := strings.Replace(conditional, `"Allow"`, `"Deny"`, 1)
	minimum := "z_"
	maximum := strings.Repeat("x", 1209) + "AZaz09_+=,.@:/z"
	boundary := strings.Replace(entry(principal), `"Effect":`, `"Condition":{"StringEquals":{"sts:ExternalId":[`+quote(minimum)+`,`+quote(maximum)+`]}},"Effect":`, 1)
	boundaryDeny := strings.Replace(boundary, `"Allow"`, `"Deny"`, 1)
	direct := entry(principal)
	wrap := func(text string) string { return `{"Version":"2012-10-17","Statement":` + text + `}` }
	type attempt struct {
		external *string
		allowed  bool
	}
	plans := []struct {
		text     string
		attempts []attempt
	}{
		{wrap(allow), []attempt{{nil, true}}},
		{wrap(entry("[" + principal + "," + root + "]")), []attempt{{nil, true}}},
		{wrap(entry("[" + root + "]")), []attempt{{nil, false}}},
		{wrap(conditional), []attempt{{aws.String("decision-one"), true}, {aws.String("decision-two"), true}, {nil, false}, {aws.String("wrong-value"), false}, {aws.String("Decision-one"), false}}},
		{wrap("[" + allow + "," + deny + "]"), []attempt{{aws.String("decision-one"), false}, {aws.String("decision-two"), false}, {nil, true}, {aws.String("wrong-value"), true}}},
		{wrap("[" + deny + "," + allow + "]"), []attempt{{aws.String("decision-one"), false}, {aws.String("decision-two"), false}, {nil, true}}},
		{wrap(boundary), []attempt{{aws.String(minimum), true}, {aws.String(maximum), true}, {nil, false}, {aws.String("Z_"), false}, {aws.String(strings.Repeat("x", 1209) + "AZaz09_+=,.@:/Z"), false}}},
		{wrap("[" + direct + "," + boundaryDeny + "]"), []attempt{{aws.String(minimum), false}, {aws.String(maximum), false}, {nil, true}}},
		{wrap("[" + boundaryDeny + "," + direct + "]"), []attempt{{aws.String(minimum), false}, {aws.String(maximum), false}, {nil, true}}},
	}
	// Refuse fixtures whose compact boundary conditions exceed the trust quota.
	// This is a fixture guard, before any public read or restoration ownership.
	for _, plan := range plans {
		if len(plan.text) > trustPolicyQuota {
			return false
		}
	}
	if !preserved(ctx, roles) {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := admin.UpdateAssumeRolePolicy(clean, &iam.UpdateAssumeRolePolicyInput{RoleName: roles[1].RoleName, PolicyDocument: aws.String(trust)})
		// Attempt original reads even when the restoration write fails.
		state := preserved(clean, roles)
		if err != nil || !state {
			passed = false
		}
	}()
	credentials := []aws.Credentials{source, issued}
	const name = "trust-array-session"
	for _, plan := range plans {
		_, err := admin.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{RoleName: roles[1].RoleName, PolicyDocument: aws.String(plan.text)})
		current := slices.Clone(roles)
		current[1].AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(plan.text), "+", "%20"))
		if err != nil || !preserved(ctx, current) {
			return false
		}
		for _, decision := range plan.attempts {
			started := time.Now()
			out, err := issuer.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: roles[1].Arn, RoleSessionName: aws.String(name), DurationSeconds: aws.Int32(900), ExternalId: decision.external})
			finished := time.Now()
			if !decision.allowed {
				if !errorCode(err, "AccessDenied") {
					return false
				}
				params := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {aws.ToString(roles[1].Arn)}, "RoleSessionName": {name}, "DurationSeconds": {"900"}}
				if decision.external != nil {
					params.Set("ExternalId", *decision.external)
				}
				data, status, id, signed := signedQuery(ctx, client, source, bundle.STSEndpoint, bundle.Region, "sts", "POST", params)
				if !signed || status != http.StatusForbidden || !queryErrorEnvelope(data, "sts", status, "AccessDenied", id) {
					return false
				}
			} else {
				if err != nil || !sessionFields(out, bundle.Account, aws.ToString(roles[1].RoleName), aws.ToString(roles[1].RoleId), name, 900, started, finished) {
					return false
				}
				fresh := aws.Credentials{AccessKeyID: aws.ToString(out.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(out.Credentials.SecretAccessKey), SessionToken: aws.ToString(out.Credentials.SessionToken)}
				for _, old := range credentials {
					if fresh.AccessKeyID == old.AccessKeyID || fresh.SecretAccessKey == old.SecretAccessKey || fresh.SessionToken == old.SessionToken {
						return false
					}
				}
				credentials = append(credentials, fresh)
				freshIAM, freshSTS := makeIAM(fresh), makeSTS(fresh)
				if freshIAM == nil || freshSTS == nil {
					return false
				}
				got, err := freshIAM.GetRole(ctx, &iam.GetRoleInput{RoleName: roles[1].RoleName})
				if err != nil || got == nil || !sameRoleFields(got.Role, &current[1]) {
					return false
				}
				identity, err := freshSTS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
				if err != nil || !callerIdentityFields(identity, bundle.Account, aws.ToString(roles[1].RoleId)+":"+name, "arn:aws:sts::"+bundle.Account+":assumed-role/"+aws.ToString(roles[1].RoleName)+"/"+name) {
					return false
				}
			}
			if !preserved(ctx, current) {
				return false
			}
		}
	}
	return true
}
