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
)

const userPolicyQuota = 2048
const userQuotaPolicy = "quota-input"
const userQuotaSpill = "quota-spill"

// Count the approved raw non-whitespace characters, separately from UTF-8 bytes
// and the 131072-character per-document model limit.
func policyQuotaCharacters(text string) int {
	size := 0
	for _, r := range text {
		if !strings.ContainsRune(" \t\r\n", r) {
			size++
		}
	}
	return size
}

// Duplicate the independently supplied allowance using only inert Id metadata.
// The original plus these copies total 2047, 2048 and 2049 characters.
func userQuotaDocuments(read string) (near, at, over string, ok bool) {
	var root map[string]json.RawMessage
	if !utf8.ValidString(read) || !strings.HasPrefix(read, "{") || json.Unmarshal([]byte(read), &root) != nil || root == nil {
		return "", "", "", false
	}
	if _, exists := root["Id"]; exists {
		return "", "", "", false
	}
	withID := func(padding int) string { return `{"Id":"` + strings.Repeat("é", padding) + `",` + read[1:] }
	padding := userPolicyQuota - policyQuotaCharacters(read) - policyQuotaCharacters(withID(0))
	if padding < 1 || utf8.RuneCountInString(read)+8+padding+1+7 > policyDocumentMax {
		return "", "", "", false
	}
	return withID(padding - 1), withID(padding), withID(padding + 1), true
}

// Own only two fixed proven-absent policies; originals/unknown names are never
// cleanup targets. Delete and absence failures cannot suppress later stages.
func userQuotaRestored(ctx context.Context, admin *iam.Client, name string,
	baseline func(context.Context, []knownPolicy) bool, original []knownPolicy) bool {
	clean := true
	for _, policy := range []string{userQuotaPolicy, userQuotaSpill} {
		_, removed := admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		_, absent := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if (removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") {
			clean = false
		}
	}
	preserved := baseline(ctx, original)
	return clean && preserved
}

func checkUserPolicyQuota(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, read string) (passed bool) {
	near, at, over, ok := userQuotaDocuments(read)
	if !ok || len(keys) != 2 || keys[0] == nil || aws.ToString(keys[0].AccessKeyId) == bootstrap.AccessKeyID {
		return false
	}
	baseline := userKeyBaseline(ctx, admin, user, client, bootstrap, bundle, users, keys)
	if baseline == nil {
		return false
	}
	name := aws.ToString(users[1].UserName)
	original := []knownPolicy{{"read", read}}
	if !baseline(ctx, original) {
		return false
	}
	for _, policy := range []string{userQuotaPolicy, userQuotaSpill} {
		_, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !userQuotaRestored(clean, admin, name, baseline, original) {
			passed = false
		}
	}()
	ordinary := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	rejected := func(policy, text string, expected []knownPolicy) bool {
		for caller, signer := range []aws.Credentials{bootstrap, ordinary} {
			code, status := "LimitExceeded", http.StatusConflict
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"PutUserPolicy"}, "Version": {"2010-05-08"}, "UserName": {name}, "PolicyName": {policy}, "PolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) || !baseline(ctx, expected) {
				return false
			}
		}
		return true
	}
	put := func(policy, text string) bool {
		_, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy), PolicyDocument: aws.String(text)})
		return err == nil && baseline(ctx, []knownPolicy{{policy, text}, original[0]})
	}
	remove := func(policy string) bool {
		_, err := admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if err != nil {
			return false
		}
		_, err = admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		return errorCode(err, "NoSuchEntity") && baseline(ctx, original)
	}
	// Adjacent aggregate overflow rejects creation while each document is itself
	// below 2048. Replacement at the full limit must exclude the previous copy.
	if !rejected(userQuotaPolicy, over, original) {
		return false
	}
	for _, text := range []string{near, at, at, "\t\r\n " + at + "\n\t "} {
		if !put(userQuotaPolicy, text) {
			return false
		}
	}
	full := []knownPolicy{{userQuotaPolicy, "\t\r\n " + at + "\n\t "}, original[0]}
	return rejected(userQuotaPolicy, over, full) && rejected(userQuotaSpill, read, full) &&
		remove(userQuotaPolicy) && put(userQuotaSpill, at) && remove(userQuotaSpill)
}

// Fixed names are never adopted from a returned policy collection.
const userCountText = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`

var userCountNames = [...]string{"count-00", "count-01", "count-02", "count-03", "count-04", "count-05", "count-06", "count-07", "count-08", "count-09"}

func userCountDocumentFits(read string) bool {
	var root map[string]json.RawMessage
	if !utf8.ValidString(read) || json.Unmarshal([]byte(read), &root) != nil || root == nil ||
		utf8.RuneCountInString(read) > policyDocumentMax || policyQuotaCharacters(read)+10*policyQuotaCharacters(userCountText) > userPolicyQuota {
		return false
	}
	for _, r := range read {
		if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
			return false
		}
	}
	return true
}

func userCountRestored(ctx context.Context, admin *iam.Client, name string,
	baseline func(context.Context, []knownPolicy) bool, original []knownPolicy) bool {
	clean := true
	for _, policy := range userCountNames {
		_, removed := admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		_, absent := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if (removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") {
			clean = false
		}
	}
	unchanged := baseline(ctx, original)
	return clean && unchanged
}

func checkUserPolicyCount(ctx context.Context, admin, user *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, read string) (passed bool) {
	if !userCountDocumentFits(read) || admin == nil || user == nil || client == nil || len(users) != 2 || len(keys) != 2 ||
		aws.ToString(users[0].UserName) == "" || aws.ToString(users[1].UserName) == "" ||
		strings.EqualFold(aws.ToString(users[0].UserName), aws.ToString(users[1].UserName)) ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" ||
		!accessKeyFields(keys[0], aws.ToString(users[1].UserName)) || !accessKeyFields(keys[1], aws.ToString(users[1].UserName)) ||
		keys[0].Status != types.StatusTypeActive || keys[1].Status != types.StatusTypeActive ||
		aws.ToString(keys[0].AccessKeyId) == bootstrap.AccessKeyID || aws.ToString(keys[1].AccessKeyId) == bootstrap.AccessKeyID {
		return false
	}
	baseline := userKeyBaseline(ctx, admin, user, client, bootstrap, bundle, users, keys)
	original := []knownPolicy{{"read", read}}
	if baseline == nil || !baseline(ctx, original) {
		return false
	}
	name := aws.ToString(users[1].UserName)
	for _, policy := range userCountNames {
		_, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !userCountRestored(clean, admin, name, baseline, original) {
			passed = false
		}
	}()
	current := slices.Clone(original)
	put := func(policy, text string) bool {
		_, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy), PolicyDocument: aws.String(text)})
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
	for _, policy := range userCountNames[:9] {
		if !put(policy, userCountText) {
			return false
		}
	}
	if !put(userCountNames[0], userCountText) || !put(userCountNames[0], "\t\r\n "+userCountText+"\n\t ") {
		return false
	}
	ordinary := aws.Credentials{AccessKeyID: aws.ToString(keys[0].AccessKeyId), SecretAccessKey: aws.ToString(keys[0].SecretAccessKey)}
	for _, text := range []string{userCountText, "0"} {
		for caller, signer := range []aws.Credentials{bootstrap, ordinary} {
			code, status := "LimitExceeded", http.StatusConflict
			if text == "0" {
				code, status = "MalformedPolicyDocument", http.StatusBadRequest
			}
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"PutUserPolicy"}, "Version": {"2010-05-08"}, "UserName": {name}, "PolicyName": {userCountNames[9]}, "PolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) || !baseline(ctx, current) {
				return false
			}
		}
	}
	_, err := admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userCountNames[0])})
	if err != nil {
		return false
	}
	_, err = admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(userCountNames[0])})
	current = slices.DeleteFunc(current, func(policy knownPolicy) bool { return policy.name == userCountNames[0] })
	return errorCode(err, "NoSuchEntity") && baseline(ctx, current) && put(userCountNames[9], userCountText)
}
