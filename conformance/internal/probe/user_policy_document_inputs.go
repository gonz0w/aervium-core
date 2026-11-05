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

const userDocumentPolicy = "document-input"

func checkUserPolicyDocumentInputs(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	return checkUserPolicyDocumentLifecycle(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy) &&
		checkUserPolicyDocumentRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy)
}

// Own only an independently proposed absent name, reusing it sequentially for
// three documents. Original policy names/text and all live key identities survive.
func checkUserPolicyDocumentLifecycle(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) (passed bool) {
	documents, _, ok := policyDocuments(readPolicy)
	if !ok || len(keys) != 2 || keys[0] == nil || aws.ToString(keys[0].AccessKeyId) == bootstrap.AccessKeyID {
		return false
	}
	baseline := userKeyBaseline(ctx, admin, user, client, bootstrap, bundle, users, keys)
	if baseline == nil {
		return false
	}
	name := aws.ToString(users[1].UserName)
	original := []knownPolicy{{"read", readPolicy}}
	if !baseline(ctx, original) {
		return false
	}
	_, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userDocumentPolicy)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := admin.DeleteUserPolicy(clean, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userDocumentPolicy)})
		if err != nil && !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		_, err = admin.GetUserPolicy(clean, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userDocumentPolicy)})
		if !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		if !baseline(clean, original) {
			passed = false
		}
	}()
	for _, text := range documents {
		_, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userDocumentPolicy), PolicyDocument: aws.String(text)})
		if err != nil || !baseline(ctx, []knownPolicy{{userDocumentPolicy, text}, original[0]}) {
			return false
		}
		_, err = admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userDocumentPolicy)})
		if err != nil {
			return false
		}
		_, err = admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userDocumentPolicy)})
		if !errorCode(err, "NoSuchEntity") || !baseline(ctx, original) {
			return false
		}
	}
	return true
}

// Seven malformed documents, both known-original and absent proposed targets,
// under administrator and ordinary-user keys. Authorization precedes parsing.
func checkUserPolicyDocumentRejections(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, readPolicy string) bool {
	_, documents, ok := policyDocuments(readPolicy)
	if !ok || len(users) != 2 || len(keys) != 2 || keys[0] == nil || aws.ToString(keys[0].AccessKeyId) == bootstrap.AccessKeyID {
		return false
	}
	issued := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	var requests []userKeyRejection
	for _, text := range documents {
		for _, policy := range []string{"read", userDocumentPolicy} {
			for caller, signer := range []aws.Credentials{bootstrap, issued} {
				code, status := "MalformedPolicyDocument", http.StatusBadRequest
				if caller == 1 {
					code, status = "AccessDenied", http.StatusForbidden
				}
				params := url.Values{"Action": {"PutUserPolicy"}, "Version": {"2010-05-08"}, "UserName": {aws.ToString(users[1].UserName)}, "PolicyName": {policy}, "PolicyDocument": {text}}
				requests = append(requests, userKeyRejection{signer, params, code, status})
			}
		}
	}
	return checkUserKeyRejections(ctx, admin, user, client, bootstrap, bundle, users, keys, readPolicy, requests)
}

const userGrammarPolicy = "grammar-input"

// Compact editing denies preserve the known user allowance.
func userGrammarDocuments(account string) (valid, invalid []string) {
	const deny = `{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}`
	object := `{"Version":"2012-10-17","Statement":` + deny + `}`
	array := func(count int) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.TrimSuffix(strings.Repeat(deny+",", count), ",") + `]}`
	}
	valid = []string{
		object,
		`{"Version":"2012-10-17","Id":"arrays","Statement":{"Sid":"one","Effect":"Deny","Action":["IAM:PUTUSERPOLICY","iam:DeleteUserPolicy"],"Resource":["*","*"]}}`,
		array(2), "\t\r\n " + array(2) + "\n\t ",
	}
	invalid = []string{
		`{"Version":"2012-10-17","Statement":[]}`,
		strings.Replace(object, `"Version":`, `"Unknown":true,"Version":`, 1),
		strings.Replace(object, `"Version":`, `"Version":"2012-10-17","Version":`, 1),
		strings.Replace(object, `"Effect":`, `"Effect":"Allow","Effect":`, 1),
		strings.Replace(object, `"Effect":`, `"Condition":{},"Effect":`, 1),
		strings.Replace(object, `"Action":`, `"NotAction":`, 1),
		strings.Replace(object, `"Resource":`, `"NotResource":`, 1),
		strings.Replace(object, `"Effect":`, `"Principal":{"AWS":"*"},"Effect":`, 1),
		strings.Replace(object, `"iam:PutUserPolicy"`, `["iam:PutUserPolicy",null]`, 1),
		strings.Replace(object, `"Resource":"*"`, `"Resource":["*",0]`, 1),
		strings.Replace(object, `"iam:PutUserPolicy"`, `"iam:Get*"`, 1),
		strings.Replace(object, `"Resource":"*"`, `"Resource":"arn:aws:iam::`+account+`:user/*"`, 1),
		strings.Replace(object, `"Deny"`, `"deny"`, 1),
		strings.Replace(object, `"2012-10-17"`, `"2008-10-17"`, 1),
		strings.Replace(object, `"Effect":`, `"Sid":null,"Effect":`, 1),
		strings.Replace(object, `"Version":`, `"Id":null,"Version":`, 1),
	}
	return valid, invalid
}

func checkUserPolicyGrammar(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, read string) (passed bool) {
	if admin == nil || user == nil || client == nil || len(users) != 2 || len(keys) != 2 ||
		aws.ToString(users[0].UserName) == "" || aws.ToString(users[1].UserName) == "" || strings.EqualFold(aws.ToString(users[0].UserName), aws.ToString(users[1].UserName)) ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" ||
		!accessKeyFields(keys[0], aws.ToString(users[1].UserName)) || !accessKeyFields(keys[1], aws.ToString(users[1].UserName)) ||
		keys[0].Status != types.StatusTypeActive || keys[1].Status != types.StatusTypeActive ||
		aws.ToString(keys[0].AccessKeyId) == bootstrap.AccessKeyID || aws.ToString(keys[1].AccessKeyId) == bootstrap.AccessKeyID {
		return false
	}
	var object map[string]json.RawMessage
	if !utf8.ValidString(read) || json.Unmarshal([]byte(read), &object) != nil || object == nil || utf8.RuneCountInString(read) > policyDocumentMax {
		return false
	}
	for _, r := range read {
		if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
			return false
		}
	}
	size := func(text string) int {
		n := 0
		for _, r := range text {
			if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
				n++
			}
		}
		return n
	}
	valid, invalid := userGrammarDocuments(bundle.Account)
	for _, text := range append(slices.Clone(valid), invalid...) {
		if size(read)+size(text) > 2048 || utf8.RuneCountInString(text) > policyDocumentMax {
			return false
		}
	}
	baseline := userKeyBaseline(ctx, admin, user, client, bootstrap, bundle, users, keys)
	original := []knownPolicy{{"read", read}}
	if baseline == nil || !baseline(ctx, original) {
		return false
	}
	name := aws.ToString(users[1].UserName)
	_, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userGrammarPolicy)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, removed := admin.DeleteUserPolicy(clean, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userGrammarPolicy)})
		_, absent := admin.GetUserPolicy(clean, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userGrammarPolicy)})
		unchanged := baseline(clean, original)
		if (removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") || !unchanged {
			passed = false
		}
	}()
	var current []knownPolicy
	for _, text := range valid {
		_, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userGrammarPolicy), PolicyDocument: aws.String(text)})
		current = []knownPolicy{{userGrammarPolicy, text}, original[0]}
		if err != nil || !baseline(ctx, current) {
			return false
		}
	}
	ordinary := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	for _, text := range invalid {
		for caller, signer := range []aws.Credentials{bootstrap, ordinary} {
			code, status := "MalformedPolicyDocument", http.StatusBadRequest
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"PutUserPolicy"}, "Version": {"2010-05-08"}, "UserName": {name}, "PolicyName": {userGrammarPolicy}, "PolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) || !baseline(ctx, current) {
				return false
			}
		}
	}
	return true
}

// Replace only the independently known probe-owned read policy, so its original
// allowance cannot mask matching decisions. Administrator reads preserve state
// even during intentional caller denial; both key identities remain usable.
func checkUserArrayAuthorization(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, read string) (passed bool) {
	if admin == nil || user == nil || client == nil || len(users) != 2 || len(keys) != 2 || bundle.Account == "" ||
		aws.ToString(users[0].UserName) == "" || aws.ToString(users[1].UserName) == "" ||
		strings.EqualFold(aws.ToString(users[0].UserName), aws.ToString(users[1].UserName)) ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || bootstrap.SessionToken != "" {
		return false
	}
	for _, known := range users {
		if !userFields(&known, aws.ToString(known.UserName), aws.ToString(known.Path), bundle.Account) || strings.EqualFold(aws.ToString(known.UserName), "array-absent") {
			return false
		}
	}
	for _, key := range keys {
		if !accessKeyFields(key, aws.ToString(users[1].UserName)) || key.Status != types.StatusTypeActive || aws.ToString(key.AccessKeyId) == bootstrap.AccessKeyID {
			return false
		}
	}
	if aws.ToString(keys[0].AccessKeyId) == aws.ToString(keys[1].AccessKeyId) {
		return false
	}
	quote := func(text string) string { out, _ := json.Marshal(text); return string(out) }
	own, root := quote(aws.ToString(users[1].Arn)), quote(aws.ToString(users[0].Arn))
	canonical := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iAm:gEtUsEr","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":` + own + `}}`
	if read != canonical {
		return false
	} // Fixture restriction, not server grammar.
	entry := func(effect, actions, resources string) string {
		return `{"Effect":"` + effect + `","Action":` + actions + `,"Resource":` + resources + `}`
	}
	wrap := func(text string) string { return `{"Version":"2012-10-17","Statement":` + text + `}` }
	allow := entry("Allow", `["IAM:GETUSER","iam:ListAccessKeys"]`, "["+root+","+own+"]")
	selective := entry("Deny", `"iam:GetUser"`, own)
	allDeny := entry("Deny", `["IAM:GETUSER","iam:ListAccessKeys"]`, "["+root+","+own+"]")
	type decision struct {
		action  string
		target  int
		allowed bool
	}
	both := []decision{{"GetUser", 0, true}, {"GetUser", 1, true}, {"ListAccessKeys", 0, true}, {"ListAccessKeys", 1, true}, {"GetUser", -1, false}, {"GetUserPolicy", 1, false}}
	selectiveDecisions := []decision{{"GetUser", 0, true}, {"GetUser", 1, false}, {"ListAccessKeys", 0, true}, {"ListAccessKeys", 1, true}}
	denied := []decision{{"GetUser", 0, false}, {"GetUser", 1, false}, {"ListAccessKeys", 0, false}, {"ListAccessKeys", 1, false}}
	plans := []struct {
		text      string
		decisions []decision
	}{
		{wrap(allow), both},
		{wrap(entry("Allow", `["IAM:LISTACCESSKEYS","iam:GetUser"]`, "["+own+","+root+"]")), both},
		{wrap(entry("Allow", `["iam:GetUser"]`, "["+root+"]")), []decision{{"GetUser", 0, true}, {"GetUser", 1, false}, {"ListAccessKeys", 0, false}, {"ListAccessKeys", 1, false}}},
		{wrap(entry("Allow", `["iam:GetUser","iam:ListAccessKeys"]`, "["+own+"]")), []decision{{"GetUser", 1, true}, {"ListAccessKeys", 1, true}, {"GetUser", 0, false}, {"ListAccessKeys", 0, false}}},
		{wrap("[" + allow + "," + selective + "]"), selectiveDecisions},
		{wrap("[" + selective + "," + allow + "]"), selectiveDecisions},
		{wrap("[" + allow + "," + allDeny + "]"), denied},
		{wrap("[" + entry("Deny", `["IAM:LISTACCESSKEYS","iam:GetUser"]`, "["+own+","+root+"]") + "," + allow + "]"), denied},
	}
	texts := []string{read}
	for _, plan := range plans {
		texts = append(texts, plan.text)
	}
	for _, text := range texts {
		count := 0
		for _, r := range text {
			if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
				count++
			}
			if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
				return false
			}
		}
		if count > 2048 || utf8.RuneCountInString(text) > policyDocumentMax {
			return false
		}
	}
	name, other := aws.ToString(users[1].UserName), aws.ToString(users[0].UserName)
	originalKeys := []knownKey{{keys[0], types.StatusTypeActive}, {keys[1], types.StatusTypeActive}}
	var identities []*sts.Client
	for _, key := range keys {
		credentials := aws.Credentials{AccessKeyID: aws.ToString(key.AccessKeyId), SecretAccessKey: aws.ToString(key.SecretAccessKey)}
		identities = append(identities, sts.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) }))
	}
	snapshot, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(other), PolicyName: aws.String("bootstrap-admin")})
	if err != nil || snapshot == nil {
		return false
	}
	bootstrapText, err := url.QueryUnescape(aws.ToString(snapshot.PolicyDocument))
	if err != nil || !json.Valid([]byte(bootstrapText)) || !userPolicyFields(snapshot, other, "bootstrap-admin", bootstrapText) {
		return false
	}
	listed, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(other)})
	if err != nil || listed == nil || len(listed.AccessKeyMetadata) != 1 || listed.IsTruncated || listed.Marker != nil {
		return false
	}
	metadata := listed.AccessKeyMetadata[0]
	if aws.ToString(metadata.UserName) != other || aws.ToString(metadata.AccessKeyId) != bootstrap.AccessKeyID || metadata.Status != types.StatusTypeActive || !validCreateDate(metadata.CreateDate) {
		return false
	}
	rootKey := &types.AccessKey{UserName: aws.String(other), AccessKeyId: aws.String(bootstrap.AccessKeyID), Status: types.StatusTypeActive, CreateDate: metadata.CreateDate}
	preserved := func(check context.Context, text string) bool {
		all, err := admin.ListUsers(check, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
		if err != nil || !userPageFields(all, users, false) || !keysPreserved(check, admin, name, originalKeys) || !keysPreserved(check, admin, other, []knownKey{{rootKey, types.StatusTypeActive}}) ||
			!userPoliciesPreserved(check, admin, name, []knownPolicy{{"read", text}}) || !userPoliciesPreserved(check, admin, other, []knownPolicy{{"bootstrap-admin", bootstrapText}}) {
			return false
		}
		for _, identity := range identities {
			got, err := identity.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
			if err != nil || !callerIdentityFields(got, bundle.Account, aws.ToString(users[1].UserId), aws.ToString(users[1].Arn)) {
				return false
			}
		}
		return true
	}
	if !preserved(ctx, read) {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, restored := admin.PutUserPolicy(clean, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("read"), PolicyDocument: aws.String(read)})
		state := preserved(clean, read)
		got, userErr := user.GetUser(clean, &iam.GetUserInput{})
		keyList, keyErr := user.ListAccessKeys(clean, &iam.ListAccessKeysInput{})
		if restored != nil || !state || userErr != nil || got == nil || !sameUserFields(got.User, &users[1]) || keyErr != nil || !keyListFields(keyList, originalKeys) {
			passed = false
		}
	}()
	ordinary := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	for _, plan := range plans {
		_, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("read"), PolicyDocument: aws.String(plan.text)})
		if err != nil || !preserved(ctx, plan.text) {
			return false
		}
		for _, want := range plan.decisions {
			target := "array-absent"
			if want.target >= 0 {
				target = aws.ToString(users[want.target].UserName)
			}
			params := url.Values{"Action": {want.action}, "Version": {"2010-05-08"}, "UserName": {target}}
			switch want.action {
			case "GetUser":
				got, e := user.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(target)})
				err = e
				if want.allowed && (err != nil || got == nil || !sameUserFields(got.User, &users[want.target])) {
					return false
				}
			case "ListAccessKeys":
				got, e := user.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(target)})
				err = e
				expected := originalKeys
				if want.target == 0 {
					expected = []knownKey{{rootKey, types.StatusTypeActive}}
				}
				if want.allowed && (err != nil || !keyListFields(got, expected)) {
					return false
				}
			case "GetUserPolicy":
				params.Set("PolicyName", "read")
				_, err = user.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(target), PolicyName: aws.String("read")})
			}
			if !want.allowed {
				if !errorCode(err, "AccessDenied") {
					return false
				}
				data, status, id, signed := signedIAM(ctx, client, ordinary, bundle.IAMEndpoint, bundle.Region, "POST", params)
				if !signed || status != http.StatusForbidden || !queryErrorEnvelope(data, "iam", status, "AccessDenied", id) {
					return false
				}
			}
			if !preserved(ctx, plan.text) {
				return false
			}
		}
	}
	return true
}
