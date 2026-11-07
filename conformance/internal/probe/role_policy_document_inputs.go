// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"cmp"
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

const roleDocumentPolicy = "document-input"

func checkRolePolicyDocumentInputs(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) bool {
	if client == nil || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	return checkRolePolicyDocumentLifecycle(ctx, admin, session, roles, original) &&
		checkRolePolicyDocumentRejections(ctx, admin, session, client, bootstrap, issued, bundle, roles, original) &&
		checkRolePolicyQuota(ctx, admin, session, client, bootstrap, issued, bundle, roles, original)
}

// Duplicate an independently known allowance under one proven-absent name.
// Preserve both roles/trust documents, original policies and the live session.
func checkRolePolicyDocumentLifecycle(ctx context.Context, admin, session *iam.Client,
	roles []types.Role, original []knownPolicy) (passed bool) {
	if len(roles) != 2 || len(original) != 2 || original[0].name >= original[1].name || admin == nil || session == nil {
		return false
	}
	for _, known := range original {
		if known.name == roleDocumentPolicy {
			return false
		}
	}
	documents, _, ok := policyDocuments(original[0].text)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	role := aws.ToString(roles[1].RoleName)
	_, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleDocumentPolicy)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := admin.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleDocumentPolicy)})
		if err != nil && !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		_, err = admin.GetRolePolicy(clean, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleDocumentPolicy)})
		if !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		if !roleInputsPreserved(clean, admin, session, roles, original) {
			passed = false
		}
	}()
	for _, text := range documents {
		_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleDocumentPolicy), PolicyDocument: aws.String(text)})
		if err != nil {
			return false
		}
		withTemporary := append(slices.Clone(original), knownPolicy{roleDocumentPolicy, text})
		slices.SortFunc(withTemporary, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		if !roleInputsPreserved(ctx, admin, session, roles, withTemporary) {
			return false
		}
		_, err = admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleDocumentPolicy)})
		if err != nil {
			return false
		}
		_, err = admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleDocumentPolicy)})
		if !errorCode(err, "NoSuchEntity") || !roleInputsPreserved(ctx, admin, session, roles, original) {
			return false
		}
	}
	return true
}

// Seven malformed documents on original/proposed names under both callers.
// The existing session forwards its actual token; authorization precedes parsing.
func checkRolePolicyDocumentRejections(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) bool {
	if len(roles) != 2 || len(original) != 2 || original[0].name >= original[1].name || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	for _, known := range original {
		if known.name == roleDocumentPolicy {
			return false
		}
	}
	_, documents, ok := policyDocuments(original[0].text)
	if !ok {
		return false
	}
	var requests []roleRejection
	for _, text := range documents {
		for _, policy := range []string{original[0].name, roleDocumentPolicy} {
			for caller, signer := range []aws.Credentials{bootstrap, issued} {
				code, status := "MalformedPolicyDocument", http.StatusBadRequest
				if caller == 1 {
					code, status = "AccessDenied", http.StatusForbidden
				}
				params := url.Values{"Action": {"PutRolePolicy"}, "Version": {"2010-05-08"}, "RoleName": {aws.ToString(roles[1].RoleName)}, "PolicyName": {policy}, "PolicyDocument": {text}}
				requests = append(requests, roleRejection{signer, params, code, status})
			}
		}
	}
	return checkRoleRejections(ctx, admin, session, client, bundle, roles, original, requests)
}

const rolePolicyQuota = 10240
const roleQuotaPolicy = "quota-input"
const roleQuotaSpill = "quota-spill"

// Decorate only the known allowance; both independently supplied originals
// contribute to the aggregate. Count raw characters separately from UTF-8 bytes.
func roleQuotaDocuments(original []knownPolicy) (near, at, over string, ok bool) {
	if len(original) != 2 {
		return "", "", "", false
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
	total := 0
	for index, known := range original {
		var root map[string]json.RawMessage
		if !utf8.ValidString(known.text) || json.Unmarshal([]byte(known.text), &root) != nil || root == nil {
			return "", "", "", false
		}
		if index == 0 {
			if _, exists := root["Id"]; exists || !strings.HasPrefix(known.text, "{") {
				return "", "", "", false
			}
		}
		total += size(known.text)
	}
	read := original[0].text
	withID := func(padding int) string { return `{"Id":"` + strings.Repeat("é", padding) + `",` + read[1:] }
	padding := rolePolicyQuota - total - size(withID(0))
	if padding < 1 || utf8.RuneCountInString(read)+8+padding+1+7 > policyDocumentMax {
		return "", "", "", false
	}
	return withID(padding - 1), withID(padding), withID(padding + 1), true
}

// Attempt every owned delete/absence stage before checking the original state.
// Originals, peer policies and discovered names are never cleanup targets.
func roleQuotaRestored(ctx context.Context, admin *iam.Client, role string,
	preserved func(context.Context, []knownPolicy) bool, original []knownPolicy) bool {
	clean := true
	for _, policy := range []string{roleQuotaPolicy, roleQuotaSpill} {
		_, removed := admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(policy)})
		_, absent := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(policy)})
		if (removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") {
			clean = false
		}
	}
	unchanged := preserved(ctx, original)
	return clean && unchanged
}

func checkRolePolicyQuota(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) (passed bool) {
	if admin == nil || session == nil || client == nil || len(roles) != 2 || len(original) != 2 ||
		original[0].name >= original[1].name || aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" ||
		aws.ToString(roles[0].RoleName) == aws.ToString(roles[1].RoleName) || bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" ||
		issued.AccessKeyID == "" || issued.SecretAccessKey == "" || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	for _, known := range original {
		if known.name == "" || known.name == roleQuotaPolicy || known.name == roleQuotaSpill {
			return false
		}
	}
	near, at, over, ok := roleQuotaDocuments(original)
	preserved := func(read context.Context, expected []knownPolicy) bool {
		return roleInputsPreserved(read, admin, session, roles, expected)
	}
	if !ok || !preserved(ctx, original) {
		return false
	}
	role := aws.ToString(roles[1].RoleName)
	for _, policy := range []string{roleQuotaPolicy, roleQuotaSpill} {
		_, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(policy)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !roleQuotaRestored(clean, admin, role, preserved, original) {
			passed = false
		}
	}()
	current := func(policy, text string) []knownPolicy {
		out := append(slices.Clone(original), knownPolicy{policy, text})
		slices.SortFunc(out, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		return out
	}
	rejected := func(policy, text string, expected []knownPolicy) bool {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "LimitExceeded", http.StatusConflict
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"PutRolePolicy"}, "Version": {"2010-05-08"}, "RoleName": {role}, "PolicyName": {policy}, "PolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) || !preserved(ctx, expected) {
				return false
			}
		}
		return true
	}
	put := func(policy, text string) bool {
		_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(policy), PolicyDocument: aws.String(text)})
		return err == nil && preserved(ctx, current(policy, text))
	}
	remove := func(policy string) bool {
		_, err := admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(policy)})
		if err != nil {
			return false
		}
		_, err = admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(policy)})
		return errorCode(err, "NoSuchEntity") && preserved(ctx, original)
	}
	if !rejected(roleQuotaPolicy, over, original) {
		return false
	}
	for _, text := range []string{near, at, at, "\t\r\n " + at + "\n\t "} {
		if !put(roleQuotaPolicy, text) {
			return false
		}
	}
	full := current(roleQuotaPolicy, "\t\r\n "+at+"\n\t ")
	return rejected(roleQuotaPolicy, over, full) && rejected(roleQuotaSpill, original[0].text, full) &&
		remove(roleQuotaPolicy) && put(roleQuotaSpill, at) && remove(roleQuotaSpill)
}

// Fixed owned names are independent of returned policy collections.
var roleCountNames = [...]string{"count-00", "count-01", "count-02", "count-03", "count-04", "count-05", "count-06", "count-07", "count-08"}

// Even the proposed eleventh policy fits the aggregate, isolating count admission.
func roleCountDocumentsFit(original []knownPolicy) bool {
	if len(original) != 2 {
		return false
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
	for index, known := range original {
		var object map[string]json.RawMessage
		extra := 0
		if index == 0 {
			extra = 7
		}
		if !utf8.ValidString(known.text) || json.Unmarshal([]byte(known.text), &object) != nil || object == nil || utf8.RuneCountInString(known.text)+extra > policyDocumentMax {
			return false
		}
		for _, r := range known.text {
			if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
				return false
			}
		}
	}
	return 10*size(original[0].text)+size(original[1].text) <= rolePolicyQuota
}

func roleCountRestored(ctx context.Context, admin *iam.Client, name string,
	baseline func(context.Context, []knownPolicy) bool, original []knownPolicy) bool {
	clean := true
	for _, policy := range roleCountNames {
		_, removed := admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(policy)})
		_, absent := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(policy)})
		if (removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") {
			clean = false
		}
	}
	unchanged := baseline(ctx, original)
	return clean && unchanged
}

func checkRolePolicyCount(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) (passed bool) {
	if !roleCountDocumentsFit(original) || admin == nil || session == nil || client == nil || len(roles) != 2 ||
		original[0].name == "" || original[1].name == "" || original[0].name >= original[1].name ||
		aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" || strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || issued.AccessKeyID == "" || issued.SecretAccessKey == "" || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	for _, known := range original {
		if slices.Contains(roleCountNames[:], known.name) {
			return false
		}
	}
	baseline := func(read context.Context, expected []knownPolicy) bool {
		return roleInputsPreserved(read, admin, session, roles, expected)
	}
	if !baseline(ctx, original) {
		return false
	}
	name := aws.ToString(roles[1].RoleName)
	for _, policy := range roleCountNames {
		_, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(policy)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !roleCountRestored(clean, admin, name, baseline, original) {
			passed = false
		}
	}()
	current := slices.Clone(original)
	put := func(policy, text string) bool {
		_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(policy), PolicyDocument: aws.String(text)})
		if err != nil {
			return false
		}
		found := false
		for index := range current {
			if current[index].name == policy {
				current[index].text, found = text, true
			}
		}
		if !found {
			current = append(current, knownPolicy{policy, text})
		}
		slices.SortFunc(current, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		return baseline(ctx, current)
	}
	for _, policy := range roleCountNames[:8] {
		if !put(policy, original[0].text) {
			return false
		}
	}
	if !put(roleCountNames[0], original[0].text) || !put(roleCountNames[0], "\t\r\n "+original[0].text+"\n\t ") {
		return false
	}
	for _, text := range []string{original[0].text, "0"} {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "LimitExceeded", http.StatusConflict
			if text == "0" {
				code, status = "MalformedPolicyDocument", http.StatusBadRequest
			}
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"PutRolePolicy"}, "Version": {"2010-05-08"}, "RoleName": {name}, "PolicyName": {roleCountNames[8]}, "PolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) || !baseline(ctx, current) {
				return false
			}
		}
	}
	_, err := admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(roleCountNames[0])})
	if err != nil {
		return false
	}
	_, err = admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(roleCountNames[0])})
	current = slices.DeleteFunc(current, func(policy knownPolicy) bool { return policy.name == roleCountNames[0] })
	return errorCode(err, "NoSuchEntity") && baseline(ctx, current) && put(roleCountNames[8], original[0].text)
}

const roleGrammarPolicy = "grammar-input"

// Fixed denies preserve the known allowance and never add permission.
func roleGrammarDocuments(account string) (valid, invalid []string) {
	const deny = `{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}`
	object := `{"Version":"2012-10-17","Statement":` + deny + `}`
	array := func(count int) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.TrimSuffix(strings.Repeat(deny+",", count), ",") + `]}`
	}
	valid = []string{
		object,
		`{"Version":"2012-10-17","Id":"arrays","Statement":{"Sid":"one","Effect":"Deny","Action":["IAM:PUTROLEPOLICY","iam:DeleteRolePolicy"],"Resource":["*","*"]}}`,
		`{"Version":"2012-10-17","Statement":[` + deny + `,` + deny + `]}`,
		array(64), "\t\r\n " + array(64) + "\n\t ",
	}
	invalid = []string{
		array(65), `{"Version":"2012-10-17","Statement":[]}`,
		strings.Replace(object, `"Version":`, `"Unknown":true,"Version":`, 1),
		strings.Replace(object, `"Version":`, `"Version":"2012-10-17","Version":`, 1),
		strings.Replace(object, `"Effect":`, `"Effect":"Allow","Effect":`, 1),
		strings.Replace(object, `"Effect":`, `"Condition":{},"Effect":`, 1),
		strings.Replace(object, `"Action":`, `"NotAction":`, 1),
		strings.Replace(object, `"Resource":`, `"NotResource":`, 1),
		strings.Replace(object, `"Effect":`, `"Principal":{"AWS":"*"},"Effect":`, 1),
		strings.Replace(object, `"iam:PutRolePolicy"`, `["iam:PutRolePolicy",null]`, 1),
		strings.Replace(object, `"Resource":"*"`, `"Resource":["*",0]`, 1),
		strings.Replace(object, `"iam:PutRolePolicy"`, `"iam:Get*"`, 1),
		strings.Replace(object, `"Resource":"*"`, `"Resource":"arn:aws:iam::`+account+`:role/*"`, 1),
		strings.Replace(object, `"Deny"`, `"deny"`, 1),
		strings.Replace(object, `"2012-10-17"`, `"2008-10-17"`, 1),
		strings.Replace(object, `"Effect":`, `"Sid":null,"Effect":`, 1),
		strings.Replace(object, `"Version":`, `"Id":null,"Version":`, 1),
	}
	return valid, invalid
}

func checkRolePolicyGrammar(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) (passed bool) {
	if admin == nil || session == nil || client == nil || len(roles) != 2 || len(original) != 2 ||
		original[0].name == "" || original[1].name == "" || original[0].name >= original[1].name ||
		aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || issued.AccessKeyID == "" ||
		issued.SecretAccessKey == "" || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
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
	total := 0
	for _, known := range original {
		var object map[string]json.RawMessage
		if known.name == roleGrammarPolicy || !utf8.ValidString(known.text) ||
			json.Unmarshal([]byte(known.text), &object) != nil || object == nil || utf8.RuneCountInString(known.text) > policyDocumentMax {
			return false
		}
		for _, r := range known.text {
			if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
				return false
			}
		}
		total += size(known.text)
	}
	valid, invalid := roleGrammarDocuments(bundle.Account)
	for _, text := range append(slices.Clone(valid), invalid...) {
		if total+size(text) > rolePolicyQuota || utf8.RuneCountInString(text) > policyDocumentMax {
			return false
		}
	}
	preserved := func(read context.Context, expected []knownPolicy) bool {
		return roleInputsPreserved(read, admin, session, roles, expected)
	}
	if !preserved(ctx, original) {
		return false
	}
	role := aws.ToString(roles[1].RoleName)
	_, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleGrammarPolicy)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, removed := admin.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleGrammarPolicy)})
		_, absent := admin.GetRolePolicy(clean, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleGrammarPolicy)})
		unchanged := preserved(clean, original)
		if (removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") || !unchanged {
			passed = false
		}
	}()
	var current []knownPolicy
	for _, text := range valid {
		_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(roleGrammarPolicy), PolicyDocument: aws.String(text)})
		current = append(slices.Clone(original), knownPolicy{roleGrammarPolicy, text})
		slices.SortFunc(current, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		if err != nil || !preserved(ctx, current) {
			return false
		}
	}
	for _, text := range invalid {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "MalformedPolicyDocument", http.StatusBadRequest
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"PutRolePolicy"}, "Version": {"2010-05-08"}, "RoleName": {role}, "PolicyName": {roleGrammarPolicy}, "PolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) || !preserved(ctx, current) {
				return false
			}
		}
	}
	return true
}

// Replace both known grants so unrelated original allowances cannot mask array
// decisions. Restore both originals independently; no returned name is owned.
func checkRoleArrayAuthorization(ctx context.Context, admin, session *iam.Client, identity *sts.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, sessionName string) (passed bool) {
	if admin == nil || session == nil || identity == nil || client == nil || len(roles) != 2 || len(original) != 2 ||
		bundle.Account == "" || sessionName == "" || original[0].name != "read" || original[1].name != "second" ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || bootstrap.SessionToken != "" ||
		issued.AccessKeyID == "" || issued.SecretAccessKey == "" || issued.SessionToken == "" || issued.AccessKeyID == bootstrap.AccessKeyID ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) {
		return false
	}
	for _, known := range roles {
		trust, err := url.QueryUnescape(aws.ToString(known.AssumeRolePolicyDocument))
		if err != nil || !json.Valid([]byte(trust)) || aws.ToString(known.RoleName) == "" ||
			strings.EqualFold(aws.ToString(known.RoleName), "array-absent") ||
			aws.ToInt32(known.MaxSessionDuration) < 3600 || aws.ToInt32(known.MaxSessionDuration) > 43200 ||
			!roleFields(&known, aws.ToString(known.RoleName), aws.ToString(known.Path), bundle.Account, trust, aws.ToInt32(known.MaxSessionDuration), known.Description) {
			return false
		}
	}
	quote := func(text string) string { out, _ := json.Marshal(text); return string(out) }
	own, root := quote(aws.ToString(roles[1].Arn)), quote(aws.ToString(roles[0].Arn))
	canonical := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":` + own + `}}`
	for _, known := range original {
		if strings.TrimSpace(known.text) != canonical {
			return false
		} // Fixture restriction, not server grammar.
	}
	entry := func(effect, actions, resources string) string {
		return `{"Effect":"` + effect + `","Action":` + actions + `,"Resource":` + resources + `}`
	}
	wrap := func(text string) string { return `{"Version":"2012-10-17","Statement":` + text + `}` }
	allow := entry("Allow", `["IAM:GETROLE","iam:ListRolePolicies"]`, "["+root+","+own+"]")
	selective := entry("Deny", `"iam:GetRole"`, own)
	allDeny := entry("Deny", `["IAM:GETROLE","iam:ListRolePolicies"]`, "["+root+","+own+"]")
	type decision struct {
		action  string
		target  int
		allowed bool
	}
	both := []decision{{"GetRole", 0, true}, {"GetRole", 1, true}, {"ListRolePolicies", 0, true}, {"ListRolePolicies", 1, true}, {"GetRole", -1, false}, {"GetRolePolicy", 1, false}}
	selectiveDecisions := []decision{{"GetRole", 0, true}, {"GetRole", 1, false}, {"ListRolePolicies", 0, true}, {"ListRolePolicies", 1, true}}
	denied := []decision{{"GetRole", 0, false}, {"GetRole", 1, false}, {"ListRolePolicies", 0, false}, {"ListRolePolicies", 1, false}}
	plans := []struct {
		text      string
		decisions []decision
	}{
		{wrap(allow), both},
		{wrap(entry("Allow", `["IAM:LISTROLEPOLICIES","iam:GetRole"]`, "["+own+","+root+"]")), both},
		{wrap(entry("Allow", `["iam:GetRole"]`, "["+root+"]")), []decision{{"GetRole", 0, true}, {"GetRole", 1, false}, {"ListRolePolicies", 0, false}, {"ListRolePolicies", 1, false}}},
		{wrap(entry("Allow", `["iam:GetRole","iam:ListRolePolicies"]`, "["+own+"]")), []decision{{"GetRole", 1, true}, {"ListRolePolicies", 1, true}, {"GetRole", 0, false}, {"ListRolePolicies", 0, false}}},
		{wrap("[" + allow + "," + selective + "]"), selectiveDecisions},
		{wrap("[" + selective + "," + allow + "]"), selectiveDecisions},
		{wrap("[" + allow + "," + allDeny + "]"), denied},
		{wrap("[" + entry("Deny", `["IAM:LISTROLEPOLICIES","iam:GetRole"]`, "["+own+","+root+"]") + "," + allow + "]"), denied},
	}

	// second loses its original read grant without adding any read permission.
	const editingDeny = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`
	texts := []string{original[0].text, original[1].text, editingDeny}
	for _, plan := range plans {
		texts = append(texts, plan.text)
	}
	size := func(text string) (int, bool) {
		count := 0
		if !utf8.ValidString(text) || utf8.RuneCountInString(text) > policyDocumentMax {
			return 0, false
		}
		for _, r := range text {
			if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
				count++
			}
			if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
				return 0, false
			}
		}
		return count, true
	}
	// Either original may coexist with each replacement, including cleanup.
	maxSize := 0
	for _, text := range texts {
		n, ok := size(text)
		if !ok {
			return false
		}
		maxSize = max(maxSize, n)
	}
	if 2*maxSize > rolePolicyQuota {
		return false
	}
	name, other := aws.ToString(roles[1].RoleName), aws.ToString(roles[0].RoleName)
	preserved := func(check context.Context, expected []knownPolicy) bool {
		all, err := admin.ListRoles(check, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(all, roles) || !rolePoliciesPreserved(check, admin, name, expected) {
			return false
		}
		empty, err := admin.ListRolePolicies(check, &iam.ListRolePoliciesInput{RoleName: aws.String(other), MaxItems: aws.Int32(1000)})
		if err != nil || !rolePolicyListFields(empty, nil, false) {
			return false
		}
		got, err := identity.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		return err == nil && callerIdentityFields(got, bundle.Account, aws.ToString(roles[1].RoleId)+":"+sessionName,
			"arn:aws:sts::"+bundle.Account+":assumed-role/"+name+"/"+sessionName)
	}
	if !preserved(ctx, original) {
		return false
	}
	got, err := session.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if err != nil || got == nil || !sameRoleFields(got.Role, &roles[1]) {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		restored := true
		for _, known := range original {
			_, err := admin.PutRolePolicy(clean, &iam.PutRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(known.name), PolicyDocument: aws.String(known.text)})
			if err != nil {
				restored = false
			}
		}
		state := preserved(clean, original)
		got, err := session.GetRole(clean, &iam.GetRoleInput{RoleName: aws.String(name)})
		if !restored || !state || err != nil || got == nil || !sameRoleFields(got.Role, &roles[1]) {
			passed = false
		}
	}()
	current := []knownPolicy{original[0], {"second", editingDeny}}
	_, err = admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String("second"), PolicyDocument: aws.String(editingDeny)})
	if err != nil || !preserved(ctx, current) {
		return false
	}
	for _, plan := range plans {
		current[0].text = plan.text
		_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String("read"), PolicyDocument: aws.String(plan.text)})
		if err != nil || !preserved(ctx, current) {
			return false
		}
		for _, want := range plan.decisions {
			target := "array-absent"
			if want.target >= 0 {
				target = aws.ToString(roles[want.target].RoleName)
			}
			params := url.Values{"Action": {want.action}, "Version": {"2010-05-08"}, "RoleName": {target}}
			switch want.action {
			case "GetRole":
				got, e := session.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(target)})
				err = e
				if want.allowed && (err != nil || got == nil || !sameRoleFields(got.Role, &roles[want.target])) {
					return false
				}
			case "ListRolePolicies":
				got, e := session.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(target)})
				err = e
				names := []string{"read", "second"}
				if want.target == 0 {
					names = nil
				}
				if want.allowed && (err != nil || !rolePolicyListFields(got, names, false)) {
					return false
				}
			case "GetRolePolicy":
				params.Set("PolicyName", "read")
				_, err = session.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(target), PolicyName: aws.String("read")})
			}
			if !want.allowed {
				if !errorCode(err, "AccessDenied") {
					return false
				}
				data, status, id, signed := signedIAM(ctx, client, issued, bundle.IAMEndpoint, bundle.Region, "POST", params)
				if !signed || status != http.StatusForbidden || !queryErrorEnvelope(data, "iam", status, "AccessDenied", id) {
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
