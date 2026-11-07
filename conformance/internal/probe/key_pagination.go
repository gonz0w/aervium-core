// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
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

// This bounded walk only reads the two existing keys. Omitted UserName uses
// the independently authenticated user client, never the bootstrap client.
func checkKeyPagination(ctx context.Context, admin, user *iam.Client, name string, first, last *types.AccessKey) bool {
	if !accessKeyFields(first, name) || !accessKeyFields(last, name) ||
		aws.ToString(first.AccessKeyId) >= aws.ToString(last.AccessKeyId) {
		return false
	}
	want := []knownKey{{first, types.StatusTypeActive}, {last, types.StatusTypeActive}}
	page, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name), MaxItems: aws.Int32(1)})
	if err != nil || !keyPageFields(page, first, true) {
		return false
	}
	// The same target may be selected explicitly or by authenticated identity.
	next, err := user.ListAccessKeys(ctx, &iam.ListAccessKeysInput{Marker: page.Marker, MaxItems: aws.Int32(1)})
	if err != nil || !keyPageFields(next, last, false) {
		return false
	}
	for _, size := range []*int32{nil, aws.Int32(1000)} {
		all, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name), MaxItems: size})
		if err != nil || !keyListFields(all, want) {
			return false
		}
		self, err := user.ListAccessKeys(ctx, &iam.ListAccessKeysInput{MaxItems: size})
		if err != nil || !keyListFields(self, want) {
			return false
		}
	}
	for _, input := range []*iam.ListAccessKeysInput{
		{UserName: aws.String("bootstrap"), Marker: page.Marker},
		{UserName: aws.String(name), Marker: aws.String(aws.ToString(page.Marker) + "!")},
		{UserName: aws.String(name), Marker: aws.String("corrupt")},
		{UserName: aws.String(name), MaxItems: aws.Int32(0)},
		{UserName: aws.String(name), MaxItems: aws.Int32(1001)},
	} {
		_, err := admin.ListAccessKeys(ctx, input)
		if !errorCode(err, "ValidationError") {
			return false
		}
	}
	_, err = admin.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name), Marker: page.Marker})
	return errorCode(err, "ValidationError") && keysPreserved(ctx, admin, name, want)
}

// A new or fully cleaned user must have a genuinely empty final key page at
// both default and maximum page sizes, with no next-page marker.
func checkEmptyKeys(ctx context.Context, admin *iam.Client, name string) bool {
	for _, size := range []*int32{nil, aws.Int32(1000)} {
		page, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name), MaxItems: size})
		if err != nil || !keyListFields(page, nil) {
			return false
		}
	}
	return true
}

// Own one proven-absent user; never disable/delete the original workflow keys.
func checkKeyMutationWalk(ctx context.Context, admin, user *iam.Client, sourceIdentity, rotationIdentity *sts.Client,
	bootstrap aws.Credentials, bundle Bundle, users []types.User, keys []*types.AccessKey, original []knownPolicy) (passed bool) {
	if admin == nil || user == nil || sourceIdentity == nil || rotationIdentity == nil || bundle.Account == "" ||
		len(users) != 2 || len(keys) != 2 || len(original) != 1 || original[0].name != "read" ||
		len(bootstrap.AccessKeyID) != 20 || len(bootstrap.SecretAccessKey) != 40 || bootstrap.SessionToken != "" ||
		strings.EqualFold(aws.ToString(users[0].UserName), aws.ToString(users[1].UserName)) {
		return false
	}
	var policy map[string]json.RawMessage
	if !utf8.ValidString(original[0].text) || json.Unmarshal([]byte(original[0].text), &policy) != nil || policy == nil {
		return false
	}
	for _, known := range users {
		if aws.ToString(known.UserName) == "" || !userFields(&known, aws.ToString(known.UserName), aws.ToString(known.Path), bundle.Account) {
			return false
		}
	}
	name, root := aws.ToString(users[1].UserName), aws.ToString(users[0].UserName)
	for _, key := range keys {
		if !accessKeyFields(key, name) || aws.ToString(key.AccessKeyId) == bootstrap.AccessKeyID {
			return false
		}
	}
	if aws.ToString(keys[0].AccessKeyId) == aws.ToString(keys[1].AccessKeyId) {
		return false
	}
	ownedName := name + "-keypages"
	if len(ownedName) > 64 || strings.EqualFold(ownedName, root) {
		return false
	}
	for _, c := range ownedName {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+=,.@-", c) {
			return false
		}
	}
	snapshot, err := admin.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(root), PolicyName: aws.String("bootstrap-admin")})
	if err != nil || snapshot == nil {
		return false
	}
	rootText, err := url.QueryUnescape(aws.ToString(snapshot.PolicyDocument))
	if err != nil || !json.Valid([]byte(rootText)) || !userPolicyFields(snapshot, root, "bootstrap-admin", rootText) {
		return false
	}
	listed, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(root)})
	if err != nil || listed == nil || len(listed.AccessKeyMetadata) != 1 || listed.IsTruncated || listed.Marker != nil {
		return false
	}
	metadata := listed.AccessKeyMetadata[0]
	if aws.ToString(metadata.UserName) != root || aws.ToString(metadata.AccessKeyId) != bootstrap.AccessKeyID || metadata.Status != types.StatusTypeActive || !validCreateDate(metadata.CreateDate) {
		return false
	}
	rootKey := &types.AccessKey{UserName: aws.String(root), AccessKeyId: aws.String(bootstrap.AccessKeyID), Status: types.StatusTypeActive, CreateDate: metadata.CreateDate}
	var ownedUser *types.User
	var allocated []*types.AccessKey
	preserved := func(check context.Context, temporary []knownKey, includeOwned bool) bool {
		wantUsers := slices.Clone(users)
		if includeOwned {
			if ownedUser == nil {
				return false
			}
			wantUsers = append(wantUsers, *ownedUser)
		}
		all, err := admin.ListUsers(check, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
		if err != nil || !userPageFields(all, wantUsers, false) ||
			!keysPreserved(check, admin, name, []knownKey{{keys[0], types.StatusTypeActive}, {keys[1], types.StatusTypeActive}}) ||
			!keysPreserved(check, admin, root, []knownKey{{rootKey, types.StatusTypeActive}}) ||
			!userPoliciesPreserved(check, admin, name, original) || !userPoliciesPreserved(check, admin, root, []knownPolicy{{"bootstrap-admin", rootText}}) {
			return false
		}
		for _, identity := range []*sts.Client{sourceIdentity, rotationIdentity} {
			got, err := identity.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
			if err != nil || !callerIdentityFields(got, bundle.Account, aws.ToString(users[1].UserId), aws.ToString(users[1].Arn)) {
				return false
			}
		}
		live, err := user.GetUser(check, &iam.GetUserInput{})
		if err != nil || live == nil || !sameUserFields(live.User, &users[1]) {
			return false
		}
		return !includeOwned || (keysPreserved(check, admin, ownedName, temporary) && userPoliciesPreserved(check, admin, ownedName, nil))
	}
	if !preserved(ctx, nil, false) {
		return false
	}
	_, err = admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(ownedName)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// Register before creation. Unknown/lost key outputs never supply cleanup IDs;
	// their unresolved allocation remains failure and belongs to process teardown.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		restored := true
		for _, key := range allocated {
			_, err := admin.DeleteAccessKey(clean, &iam.DeleteAccessKeyInput{UserName: aws.String(ownedName), AccessKeyId: key.AccessKeyId})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				restored = false
			}
		}
		emptyKeys, keyErr := admin.ListAccessKeys(clean, &iam.ListAccessKeysInput{UserName: aws.String(ownedName)})
		emptyPolicies, policyErr := admin.ListUserPolicies(clean, &iam.ListUserPoliciesInput{UserName: aws.String(ownedName)})
		_, removed := admin.DeleteUser(clean, &iam.DeleteUserInput{UserName: aws.String(ownedName)})
		_, absent := admin.GetUser(clean, &iam.GetUserInput{UserName: aws.String(ownedName)})
		unchanged := preserved(clean, nil, false)
		if !restored || (keyErr != nil && !errorCode(keyErr, "NoSuchEntity")) || (keyErr == nil && !keyListFields(emptyKeys, nil)) ||
			(policyErr != nil && !errorCode(policyErr, "NoSuchEntity")) || (policyErr == nil && (emptyPolicies == nil || !policyNamesFields(emptyPolicies.PolicyNames, emptyPolicies.IsTruncated, emptyPolicies.Marker, nil))) ||
			(removed != nil && !errorCode(removed, "NoSuchEntity")) || !errorCode(absent, "NoSuchEntity") || !unchanged {
			passed = false
		}
	}()
	created, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(ownedName)})
	if err != nil || created == nil || !userFields(created.User, ownedName, "/", bundle.Account) ||
		aws.ToString(created.User.UserId) == aws.ToString(users[0].UserId) || aws.ToString(created.User.UserId) == aws.ToString(users[1].UserId) {
		return false
	}
	ownedUser = created.User
	var current []knownKey
	if !preserved(ctx, current, true) {
		return false
	}
	createKey := func() *types.AccessKey {
		out, err := admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(ownedName)})
		if err != nil || out == nil || !accessKeyFields(out.AccessKey, ownedName) {
			return nil
		}
		id := aws.ToString(out.AccessKey.AccessKeyId)
		if id == bootstrap.AccessKeyID || id == aws.ToString(keys[0].AccessKeyId) || id == aws.ToString(keys[1].AccessKeyId) {
			return nil
		}
		for _, prior := range allocated {
			if id == aws.ToString(prior.AccessKeyId) {
				return nil
			}
		}
		allocated = append(allocated, out.AccessKey)
		current = append(current, knownKey{out.AccessKey, types.StatusTypeActive})
		if !preserved(ctx, current, true) {
			return nil
		}
		return out.AccessKey
	}
	one := createKey()
	if one == nil {
		return false
	}
	two := createKey()
	if two == nil {
		return false
	}
	first, last := one, two
	if aws.ToString(first.AccessKeyId) > aws.ToString(last.AccessKeyId) {
		first, last = last, first
	}
	page := func(marker *string, want []knownKey, more bool) (*string, bool) {
		out, err := admin.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(ownedName), Marker: marker, MaxItems: aws.Int32(1)})
		if err != nil || out == nil || len(out.AccessKeyMetadata) != len(want) || out.IsTruncated != more ||
			(more && aws.ToString(out.Marker) == "") || (!more && out.Marker != nil) {
			return nil, false
		}
		for i, known := range want {
			expected := *known.key
			expected.Status = known.status
			if !keyMetadataFields(out.AccessKeyMetadata[i], &expected) {
				return nil, false
			}
		}
		return out.Marker, preserved(ctx, current, true)
	}
	marker, ok := page(nil, []knownKey{{first, types.StatusTypeActive}}, true)
	if !ok {
		return false
	}
	update := func(key *types.AccessKey, status types.StatusType) bool {
		_, err := admin.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(ownedName), AccessKeyId: key.AccessKeyId, Status: status})
		if err != nil {
			return false
		}
		for i := range current {
			if current[i].key == key {
				current[i].status = status
			}
		}
		return preserved(ctx, current, true)
	}
	if !update(last, types.StatusTypeInactive) {
		return false
	}
	_, ok = page(marker, []knownKey{{last, types.StatusTypeInactive}}, false)
	if !ok || !update(first, types.StatusTypeInactive) {
		return false
	}
	_, ok = page(marker, []knownKey{{last, types.StatusTypeInactive}}, false)
	if !ok || !update(first, types.StatusTypeActive) || !update(last, types.StatusTypeActive) {
		return false
	}
	_, ok = page(marker, []knownKey{{last, types.StatusTypeActive}}, false)
	remove := func(key *types.AccessKey) bool {
		_, err := admin.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String(ownedName), AccessKeyId: key.AccessKeyId})
		if err != nil {
			return false
		}
		current = slices.DeleteFunc(current, func(known knownKey) bool { return known.key == key })
		return preserved(ctx, current, true)
	}
	if !ok || !remove(last) {
		return false
	}
	_, ok = page(marker, nil, false)
	if !ok {
		return false
	}
	replacement := createKey()
	if replacement == nil {
		return false
	}
	var remaining []knownKey
	if aws.ToString(replacement.AccessKeyId) > aws.ToString(first.AccessKeyId) {
		remaining = []knownKey{{replacement, types.StatusTypeActive}}
	}
	_, ok = page(marker, remaining, false)
	if !ok || !remove(first) {
		return false
	}
	_, ok = page(marker, remaining, false)
	if !ok || !remove(replacement) {
		return false
	}
	_, ok = page(marker, nil, false)
	return ok
}
