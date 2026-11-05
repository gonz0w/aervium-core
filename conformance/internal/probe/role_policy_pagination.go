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

func rolePolicyListFields(got *iam.ListRolePoliciesOutput, want []string, more bool) bool {
	return got != nil && slices.Equal(got.PolicyNames, want) && got.IsTruncated == more &&
		((more && aws.ToString(got.Marker) != "") || (!more && got.Marker == nil))
}

// Preserve both original policies and add one known name for a bounded walk.
func checkRolePolicyPagination(ctx context.Context, sdk *iam.Client, role, otherRole string, original []knownPolicy) (passed bool) {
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
			_, err := sdk.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(temporary)})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		restored, err := sdk.ListRolePolicies(clean, &iam.ListRolePoliciesInput{RoleName: aws.String(role), MaxItems: aws.Int32(1000)})
		if err != nil || !rolePolicyListFields(restored, names, false) {
			passed = false
		}
		for _, known := range original {
			got, err := sdk.GetRolePolicy(clean, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(known.name)})
			if err != nil || !rolePolicyFields(got, role, known.name, known.text) {
				passed = false
			}
		}
	}()
	initial, err := sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role), MaxItems: aws.Int32(1000)})
	if err != nil || !rolePolicyListFields(initial, names, false) {
		return false
	}
	for _, known := range original {
		got, err := sdk.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(known.name)})
		if err != nil || !rolePolicyFields(got, role, known.name, known.text) {
			return false
		}
	}
	_, err = sdk.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(temporary)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// A lost write response can still mean a committed inline policy. Register
	// only after absence is proven, but before attempting the write.
	attempted = true
	_, err = sdk.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(temporary), PolicyDocument: aws.String(original[1].text)})
	if err != nil {
		return false
	}
	stored, err := sdk.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(temporary)})
	if err != nil || !rolePolicyFields(stored, role, temporary, original[1].text) {
		return false
	}
	want := append(append([]string(nil), names...), temporary)
	var marker, firstMarker, secondMarker *string
	seen := map[string]bool{}
	for i, name := range want {
		page, err := sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role), MaxItems: aws.Int32(1), Marker: marker})
		more := i < len(want)-1
		if err != nil || !rolePolicyListFields(page, []string{name}, more) {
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
		all, err := sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role), MaxItems: size})
		if err != nil || !rolePolicyListFields(all, want, false) {
			return false
		}
	}
	_, err = sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(otherRole), Marker: firstMarker})
	if !errorCode(err, "ValidationError") {
		return false
	}
	_, err = sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role), Marker: aws.String(aws.ToString(firstMarker) + "!")})
	if !errorCode(err, "ValidationError") {
		return false
	}
	_, err = sdk.ListRoles(ctx, &iam.ListRolesInput{Marker: firstMarker})
	if !errorCode(err, "ValidationError") {
		return false
	}
	for _, size := range []int32{0, 1001} {
		_, err = sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role), MaxItems: aws.Int32(size)})
		if !errorCode(err, "ValidationError") {
			return false
		}
	}
	_, err = sdk.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(temporary)})
	if err != nil {
		return false
	}
	_, err = sdk.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(temporary)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// With the only name after the second-policy cursor removed, resume that
	// original opaque cursor and require an empty final page.
	empty, err := sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role), Marker: secondMarker})
	return err == nil && rolePolicyListFields(empty, nil, false)
}

// Fixed owned names exercise live role-policy cursors without replacing originals.
func checkRolePolicyMutationWalk(ctx context.Context, admin, session *iam.Client, sourceIdentity, sessionIdentity *sts.Client,
	bundle Bundle, source types.User, key *types.AccessKey, roles []types.Role, original []knownPolicy, sessionName string) (passed bool) {
	const middle, tail = "s-pagination", "z-pagination"
	const document = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`
	if admin == nil || session == nil || sourceIdentity == nil || sessionIdentity == nil || bundle.Account == "" || sessionName == "" ||
		len(roles) != 2 || len(original) != 2 || original[0].name != "read" || original[1].name != "second" ||
		aws.ToString(source.UserName) == "" || !userFields(&source, aws.ToString(source.UserName), aws.ToString(source.Path), bundle.Account) ||
		!accessKeyFields(key, aws.ToString(source.UserName)) ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) {
		return false
	}
	for _, known := range roles {
		trust, err := url.QueryUnescape(aws.ToString(known.AssumeRolePolicyDocument))
		if err != nil || !json.Valid([]byte(trust)) || aws.ToString(known.RoleName) == "" ||
			aws.ToInt32(known.MaxSessionDuration) < 3600 || aws.ToInt32(known.MaxSessionDuration) > 43200 ||
			!roleFields(&known, aws.ToString(known.RoleName), aws.ToString(known.Path), bundle.Account, trust, aws.ToInt32(known.MaxSessionDuration), known.Description) {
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
	if total > rolePolicyQuota {
		return false
	}
	name, other := aws.ToString(roles[1].RoleName), aws.ToString(roles[0].RoleName)
	preserved := func(check context.Context, expected []knownPolicy) bool {
		all, err := admin.ListRoles(check, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(all, roles) {
			return false
		}
		for i := range roles {
			got, err := admin.GetRole(check, &iam.GetRoleInput{RoleName: roles[i].RoleName})
			if err != nil || got == nil || !sameRoleFields(got.Role, &roles[i]) {
				return false
			}
		}
		if !rolePoliciesPreserved(check, admin, name, expected) || !rolePoliciesPreserved(check, admin, other, nil) {
			return false
		}
		live, err := session.GetRole(check, &iam.GetRoleInput{RoleName: aws.String(name)})
		if err != nil || live == nil || !sameRoleFields(live.Role, &roles[1]) {
			return false
		}
		held, err := sessionIdentity.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		if err != nil || !callerIdentityFields(held, bundle.Account, aws.ToString(roles[1].RoleId)+":"+sessionName,
			"arn:aws:sts::"+bundle.Account+":assumed-role/"+name+"/"+sessionName) {
			return false
		}
		if !userPreserved(check, admin, &source) || !keysPreserved(check, admin, aws.ToString(source.UserName), []knownKey{{key, types.StatusTypeActive}}) ||
			!userPoliciesPreserved(check, admin, aws.ToString(source.UserName), nil) {
			return false
		}
		own, err := sourceIdentity.GetCallerIdentity(check, &sts.GetCallerIdentityInput{})
		return err == nil && callerIdentityFields(own, bundle.Account, aws.ToString(source.UserId), aws.ToString(source.Arn))
	}
	if !preserved(ctx, original) {
		return false
	}

	for _, owned := range []string{middle, tail} {
		_, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(owned)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		restored := true
		for _, owned := range []string{middle, tail} {
			_, removed := admin.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(owned)})
			_, absent := admin.GetRolePolicy(clean, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(owned)})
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
		_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(owned), PolicyDocument: aws.String(document)})
		if err != nil {
			return false
		}
		current = append(current, knownPolicy{owned, document})
		slices.SortFunc(current, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		return preserved(ctx, current)
	}
	remove := func(owned string) bool {
		_, err := admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(owned)})
		if err != nil {
			return false
		}
		_, err = admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(owned)})
		current = slices.DeleteFunc(current, func(p knownPolicy) bool { return p.name == owned })
		return errorCode(err, "NoSuchEntity") && preserved(ctx, current)
	}
	page := func(marker *string, want []string, more bool, forbidden ...*string) (*string, bool) {
		got, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(name), MaxItems: aws.Int32(1), Marker: marker})
		if err != nil || !rolePolicyListFields(got, want, more) {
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
	first, ok := page(nil, []string{"read"}, true)
	if !ok {
		return false
	}
	emitted, ok := page(first, []string{middle}, true, first)
	if !ok {
		return false
	}
	// Delete the unseen tail: the old cursor must now finish at second.
	if !remove(tail) {
		return false
	}
	_, ok = page(emitted, []string{"second"}, false)
	if !ok || !put(tail) {
		return false
	}
	// Reusing the same opaque cursor now observes the inserted unseen tail.
	afterSecond, ok := page(emitted, []string{"second"}, true, first, emitted)
	if !ok || !remove(middle) {
		return false
	}
	_, ok = page(emitted, []string{"second"}, true)
	if !ok || !put(middle) {
		return false
	}
	// Reinsertion before the second-policy cursor is skipped; unseen deletion yields empty.
	_, ok = page(afterSecond, []string{tail}, false)
	if !ok || !remove(tail) {
		return false
	}
	_, ok = page(afterSecond, nil, false)
	return ok
}
