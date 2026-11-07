// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func rolePaginationPageFields(got *iam.ListRolesOutput, want []types.Role, more bool) bool {
	if got == nil || len(got.Roles) != len(want) || got.IsTruncated != more ||
		(more && aws.ToString(got.Marker) == "") || (!more && got.Marker != nil) {
		return false
	}
	for i := range want {
		if !sameRoleFields(&got.Roles[i], &want[i]) {
			return false
		}
	}
	return true
}

// The caller supplies two known roles in display-name order. A third role and
// fixed page requests and a controlled replacement test live cursor behavior.
func checkRolePagination(ctx context.Context, sdk *iam.Client, original []types.Role, prefix, path, account, trust string) (passed bool) {
	if len(original) != 2 {
		return false
	}
	name := prefix + "-z"
	var attempted []string
	defer func() {
		// Cleanup has its own deadline so caller cancellation cannot strand a
		// successfully committed allocation or prevent the restoration check.
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for i := len(attempted) - 1; i >= 0; i-- {
			_, err := sdk.DeleteRole(clean, &iam.DeleteRoleInput{RoleName: aws.String(attempted[i])})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		restored, err := sdk.ListRoles(clean, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(restored, original) {
			passed = false
		}
	}()
	initial, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1000)})
	if err != nil || !rolePageFields(initial, original) {
		return false
	}
	_, err = sdk.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// Register only after proving absence, but before mutation: a lost or
	// malformed successful creation response can still mean an allocated role.
	attempted = append(attempted, name)
	created, err := sdk.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), Path: aws.String(path + "nested/"), AssumeRolePolicyDocument: aws.String(trust)})
	if err != nil || created == nil || !roleFields(created.Role, name, path+"nested/", account, trust, 3600, nil) {
		return false
	}
	for _, known := range original {
		if aws.ToString(known.RoleId) == aws.ToString(created.Role.RoleId) {
			return false
		}
	}
	want := append(append([]types.Role(nil), original...), *created.Role)
	var marker, firstMarker *string
	seen := map[string]bool{}
	for i := range want {
		page, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1), Marker: marker})
		more := i < len(want)-1
		if err != nil || !rolePaginationPageFields(page, want[i:i+1], more) {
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
		marker = page.Marker
	}
	for _, size := range []*int32{nil, aws.Int32(1000)} {
		all, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: size})
		if err != nil || !rolePageFields(all, want) {
			return false
		}
	}
	empty, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path + "empty/")})
	if err != nil || !rolePageFields(empty, nil) {
		return false
	}
	for _, input := range []*iam.ListRolesInput{
		{PathPrefix: aws.String(path + "nested/"), Marker: firstMarker},
		{PathPrefix: aws.String(path), Marker: aws.String(aws.ToString(firstMarker) + "!")},
		{PathPrefix: aws.String(path), MaxItems: aws.Int32(1001)},
	} {
		_, err := sdk.ListRoles(ctx, input)
		if !errorCode(err, "ValidationError") {
			return false
		}
	}
	_, err = sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), Marker: firstMarker})
	if !errorCode(err, "ValidationError") {
		return false
	}
	// Resume the original opaque cursor after deleting an unseen temporary
	// role and inserting its replacement. Both original roles must survive.
	first, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1)})
	if err != nil || !rolePaginationPageFields(first, want[:1], true) {
		return false
	}
	_, err = sdk.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(name)})
	if err != nil {
		return false
	}
	_, err = sdk.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	replacement := prefix + "-s"
	_, err = sdk.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(replacement)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	attempted = append(attempted, replacement)
	created, err = sdk.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(replacement), Path: aws.String(path + "nested/"), AssumeRolePolicyDocument: aws.String(trust), Description: aws.String("pagination replacement"), MaxSessionDuration: aws.Int32(7200)})
	if err != nil || created == nil || !roleFields(created.Role, replacement, path+"nested/", account, trust, 7200, aws.String("pagination replacement")) {
		return false
	}
	for _, known := range want {
		if aws.ToString(known.RoleId) == aws.ToString(created.Role.RoleId) {
			return false
		}
	}
	want[2] = *created.Role
	next, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1), Marker: first.Marker})
	if err != nil || !rolePaginationPageFields(next, want[1:2], true) || aws.ToString(next.Marker) == aws.ToString(first.Marker) {
		return false
	}
	last, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1), Marker: next.Marker})
	if err != nil || !rolePaginationPageFields(last, want[2:], false) {
		return false
	}
	current, err := sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1000)})
	return err == nil && rolePageFields(current, want)
}
