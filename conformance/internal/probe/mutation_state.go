// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/url"
	"sort"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// Expectations come from earlier successful public calls and submitted policy
// text. Only fixed known objects are read; server results never drive a walk.
type knownPolicy struct{ name, text string }
type knownKey struct {
	key    *types.AccessKey
	status types.StatusType
}

func userPreserved(ctx context.Context, sdk *iam.Client, want *types.User) bool {
	if want == nil {
		return false
	}
	got, err := sdk.GetUser(ctx, &iam.GetUserInput{UserName: want.UserName})
	return err == nil && got != nil && sameUserFields(got.User, want)
}

func roleStateFields(got, want *types.Role, trust string) bool {
	if got == nil || want == nil {
		return false
	}
	text, err := url.QueryUnescape(aws.ToString(got.AssumeRolePolicyDocument))
	// Trust may have been legitimately replaced since creation. Check its
	// decoded submitted text separately, preserving every other known field.
	observed := *got
	observed.AssumeRolePolicyDocument = want.AssumeRolePolicyDocument
	return err == nil && text == trust && sameRoleFields(&observed, want)
}

func rolePreserved(ctx context.Context, sdk *iam.Client, want *types.Role, trust string) bool {
	if want == nil {
		return false
	}
	got, err := sdk.GetRole(ctx, &iam.GetRoleInput{RoleName: want.RoleName})
	return err == nil && got != nil && roleStateFields(got.Role, want, trust)
}

func policyNamesFields(names []string, truncated bool, marker *string, want []knownPolicy) bool {
	if len(names) != len(want) || truncated || marker != nil {
		return false
	}
	for i := range want {
		if names[i] != want[i].name {
			return false
		}
	}
	return true
}

func userPoliciesPreserved(ctx context.Context, sdk *iam.Client, name string, want []knownPolicy) bool {
	list, err := sdk.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name)})
	if err != nil || list == nil || !policyNamesFields(list.PolicyNames, list.IsTruncated, list.Marker, want) {
		return false
	}
	for _, policy := range want {
		got, err := sdk.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String(policy.name)})
		if err != nil || !userPolicyFields(got, name, policy.name, policy.text) {
			return false
		}
	}
	return true
}

func rolePoliciesPreserved(ctx context.Context, sdk *iam.Client, name string, want []knownPolicy) bool {
	list, err := sdk.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(name)})
	if err != nil || list == nil || !policyNamesFields(list.PolicyNames, list.IsTruncated, list.Marker, want) {
		return false
	}
	for _, policy := range want {
		got, err := sdk.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(policy.name)})
		if err != nil || !rolePolicyFields(got, name, policy.name, policy.text) {
			return false
		}
	}
	return true
}

func keyListFields(got *iam.ListAccessKeysOutput, want []knownKey) bool {
	if got == nil || len(got.AccessKeyMetadata) != len(want) || got.IsTruncated || got.Marker != nil {
		return false
	}
	ordered := append([]knownKey(nil), want...)
	for _, key := range ordered {
		if key.key == nil {
			return false
		}
	}
	sort.Slice(ordered, func(i, j int) bool {
		return aws.ToString(ordered[i].key.AccessKeyId) < aws.ToString(ordered[j].key.AccessKeyId)
	})
	for i, key := range ordered {
		expected := *key.key
		expected.Status = key.status
		if !keyMetadataFields(got.AccessKeyMetadata[i], &expected) {
			return false
		}
	}
	return true
}

func keysPreserved(ctx context.Context, sdk *iam.Client, name string, want []knownKey) bool {
	got, err := sdk.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(name)})
	return err == nil && keyListFields(got, want)
}

func rolePageFields(got *iam.ListRolesOutput, want []types.Role) bool {
	return rolePaginationPageFields(got, want, false)
}

// Complete pre-rejection inventories must include the independently known
// object exactly once. Missing/partial data or changed known fields cannot pass.
func userInventoryContains(got *iam.ListUsersOutput, known *types.User) bool {
	if got == nil || known == nil || !userPageFields(got, got.Users, false) {
		return false
	}
	matches := 0
	for i := range got.Users {
		if sameUserFields(&got.Users[i], known) {
			matches++
		}
	}
	return matches == 1
}

func roleInventoryContains(got *iam.ListRolesOutput, known *types.Role) bool {
	if got == nil || known == nil || !rolePageFields(got, got.Roles) {
		return false
	}
	matches := 0
	for i := range got.Roles {
		if sameRoleFields(&got.Roles[i], known) {
			matches++
		}
	}
	return matches == 1
}
