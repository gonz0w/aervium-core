// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"cmp"
	"context"
	"encoding/json"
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

func userPolicyListFields(got *iam.ListUserPoliciesOutput, want []string, more bool) bool {
	return got != nil && slices.Equal(got.PolicyNames, want) && got.IsTruncated == more &&
		((more && aws.ToString(got.Marker) != "") || (!more && got.Marker == nil))
}

// Preserve both original policies and add one known name for a bounded walk.
func checkUserPolicyPagination(ctx context.Context, sdk *iam.Client, user string, original []knownPolicy) (passed bool) {
	if len(original) != 2 || original[0].name >= original[1].name || original[1].name >= "z-pagination" {
		return false
	}
	names := []string{original[0].name, original[1].name}
	const temporary = "z-pagination"
	attempted := false
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if attempted {
			_, err := sdk.DeleteUserPolicy(clean, &iam.DeleteUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(temporary)})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		restored, err := sdk.ListUserPolicies(clean, &iam.ListUserPoliciesInput{UserName: aws.String(user), MaxItems: aws.Int32(1000)})
		if err != nil || !userPolicyListFields(restored, names, false) {
			passed = false
		}
		for _, known := range original {
			got, err := sdk.GetUserPolicy(clean, &iam.GetUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(known.name)})
			if err != nil || !userPolicyFields(got, user, known.name, known.text) {
				passed = false
			}
		}
	}()
	initial, err := sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(user), MaxItems: aws.Int32(1000)})
	if err != nil || !userPolicyListFields(initial, names, false) {
		return false
	}
	for _, known := range original {
		got, err := sdk.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(known.name)})
		if err != nil || !userPolicyFields(got, user, known.name, known.text) {
			return false
		}
	}
	_, err = sdk.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(temporary)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// A lost write response can still mean a committed inline policy. Register
	// only after absence is proven, but before attempting the write.
	attempted = true
	_, err = sdk.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(temporary), PolicyDocument: aws.String(original[1].text)})
	if err != nil {
		return false
	}
	stored, err := sdk.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(temporary)})
	if err != nil || !userPolicyFields(stored, user, temporary, original[1].text) {
		return false
	}
	want := append(append([]string(nil), names...), temporary)
	var marker, firstMarker, secondMarker *string
	seen := map[string]bool{}
	for i, name := range want {
		page, err := sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(user), MaxItems: aws.Int32(1), Marker: marker})
		more := i < len(want)-1
		if err != nil || !userPolicyListFields(page, []string{name}, more) {
			return false
		}
		if more {
			value := aws.ToString(page.Marker)
			if seen[value] {
				return false
			}
			seen[value] = true
		}
		if i == 0 {
			firstMarker = page.Marker
		}
		if i == 1 {
			secondMarker = page.Marker
		}
		marker = page.Marker
	}
	for _, size := range []*int32{nil, aws.Int32(1000)} {
		all, err := sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(user), MaxItems: size})
		if err != nil || !userPolicyListFields(all, want, false) {
			return false
		}
	}
	_, err = sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String("bootstrap"), Marker: firstMarker})
	if !errorCode(err, "ValidationError") {
		return false
	}
	_, err = sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(user), Marker: aws.String(aws.ToString(firstMarker) + "!")})
	if !errorCode(err, "ValidationError") {
		return false
	}
	_, err = sdk.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(user), Marker: firstMarker})
	if !errorCode(err, "ValidationError") {
		return false
	}
	for _, size := range []int32{0, 1001} {
		_, err = sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(user), MaxItems: aws.Int32(size)})
		if !errorCode(err, "ValidationError") {
			return false
		}
	}
	_, err = sdk.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(temporary)})
	if err != nil {
		return false
	}
	_, err = sdk.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(user), PolicyName: aws.String(temporary)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// With the only name after the read-policy cursor removed, resume that
	// original opaque cursor and require an empty final page.
	empty, err := sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(user), Marker: secondMarker})
	return err == nil && userPolicyListFields(empty, nil, false)
}

// Fixed temporary names isolate live cursor behavior without replacing originals.
func checkUserPolicyMutationWalk(ctx context.Context, admin *iam.Client, identity *sts.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, key *types.AccessKey, original []knownPolicy) (passed bool) {
	const middle, tail = "m-pagination", "z-pagination"
	const document = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`
	if admin == nil || identity == nil || bundle.Account == "" || len(users) != 2 || len(original) != 2 || original[0].name != "deny" || original[1].name != "read" ||
		len(bootstrap.AccessKeyID) != 20 || len(bootstrap.SecretAccessKey) != 40 || bootstrap.SessionToken != "" ||
		!accessKeyFields(key, aws.ToString(users[1].UserName)) || key.Status != types.StatusTypeActive || aws.ToString(key.AccessKeyId) == bootstrap.AccessKeyID ||
		aws.ToString(users[0].UserName) == "" || aws.ToString(users[1].UserName) == "" || strings.EqualFold(aws.ToString(users[0].UserName), aws.ToString(users[1].UserName)) {
		return false
	}
	for _, known := range users {
		if !userFields(&known, aws.ToString(known.UserName), aws.ToString(known.Path), bundle.Account) {
			return false
		}
	}
	total := 0
	for _, text := range []string{original[0].text, original[1].text, document, document} {
		var object map[string]json.RawMessage
		if !utf8.ValidString(text) || json.Unmarshal([]byte(text), &object) != nil || object == nil || utf8.RuneCountInString(text) > policyDocumentMax {
			return false
		}
		for _, r := range text {
			if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
				total++
			}
			if r != '\t' && r != '\r' && r != '\n' && (r < 0x20 || r > 0xff) {
				return false
			}
		}
	}
	if total > 2048 {
		return false
	}
	name, other := aws.ToString(users[1].UserName), aws.ToString(users[0].UserName)
	snapshot, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(other), PolicyName: aws.String("bootstrap-admin")})
	if err != nil || snapshot == nil {
		return false
	}
	rootText, err := url.QueryUnescape(aws.ToString(snapshot.PolicyDocument))
	if err != nil || !json.Valid([]byte(rootText)) || !userPolicyFields(snapshot, other, "bootstrap-admin", rootText) {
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
	preserved := func(check context.Context, expected []knownPolicy) bool {
		all, err := admin.ListUsers(check, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
		if err != nil || !userPageFields(all, users, false) || !keysPreserved(check, admin, name, []knownKey{{key, types.StatusTypeActive}}) ||
			!keysPreserved(check, admin, other, []knownKey{{rootKey, types.StatusTypeActive}}) || !userPoliciesPreserved(check, admin, name, expected) ||
			!userPoliciesPreserved(check, admin, other, []knownPolicy{{"bootstrap-admin", rootText}}) {
			return false
		}
		got, err := identity.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		return err == nil && callerIdentityFields(got, bundle.Account, aws.ToString(users[1].UserId), aws.ToString(users[1].Arn))
	}
	if !preserved(ctx, original) {
		return false
	}
	for _, owned := range []string{middle, tail} {
		_, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(owned)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		restored := true
		for _, owned := range []string{middle, tail} {
			_, removed := admin.DeleteUserPolicy(clean, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(owned)})
			_, absent := admin.GetUserPolicy(clean, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(owned)})
			if (removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") {
				restored = false
			}
		}
		unchanged := preserved(clean, original)
		if !restored || !unchanged {
			passed = false
		}
	}()
	current := slices.Clone(original)
	put := func(owned string) bool {
		_, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(owned), PolicyDocument: aws.String(document)})
		if err != nil {
			return false
		}
		current = append(current, knownPolicy{owned, document})
		slices.SortFunc(current, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		return preserved(ctx, current)
	}
	remove := func(owned string) bool {
		_, err := admin.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(owned)})
		if err != nil {
			return false
		}
		_, err = admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(owned)})
		current = slices.DeleteFunc(current, func(p knownPolicy) bool { return p.name == owned })
		return errorCode(err, "NoSuchEntity") && preserved(ctx, current)
	}
	page := func(marker *string, want []string, more bool, forbidden ...*string) (*string, bool) {
		got, err := admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name), MaxItems: aws.Int32(1), Marker: marker})
		if err != nil || !userPolicyListFields(got, want, more) {
			return nil, false
		}
		if more {
			for _, old := range forbidden {
				if aws.ToString(got.Marker) == aws.ToString(old) {
					return nil, false
				}
			}
		}
		if !preserved(ctx, current) {
			return nil, false
		}
		return got.Marker, true
	}
	if !put(middle) || !put(tail) {
		return false
	}
	first, ok := page(nil, []string{"deny"}, true)
	if !ok {
		return false
	}
	emitted, ok := page(first, []string{middle}, true, first)
	if !ok {
		return false
	}
	// Delete the unseen tail: the old cursor must now finish at read.
	if !remove(tail) {
		return false
	}
	_, ok = page(emitted, []string{"read"}, false)
	if !ok || !put(tail) {
		return false
	}
	// Reusing the same opaque cursor now observes the inserted unseen tail.
	afterRead, ok := page(emitted, []string{"read"}, true, first, emitted)
	if !ok || !remove(middle) {
		return false
	}
	_, ok = page(emitted, []string{"read"}, true)
	if !ok || !put(middle) {
		return false
	}
	// Reinsertion before the read cursor is skipped; unseen deletion yields empty.
	_, ok = page(afterRead, []string{tail}, false)
	if !ok || !remove(tail) {
		return false
	}
	_, ok = page(afterRead, nil, false)
	return ok
}
