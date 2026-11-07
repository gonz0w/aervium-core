// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// Only two independently proposed, proven absent names become cleanup targets.
// Three creations are sequential; complete public inventories retain originals.
func checkRoleCreateBounds(ctx context.Context, admin *iam.Client, original []types.Role, name, account, trust string) (passed bool) {
	if admin == nil || len(original) != 2 || len(name) < 1 || len(name) > 54 {
		return false
	}
	maximumName := name + strings.Repeat("A", 54-len(name)) + "_+=,.@-A09"
	names := []string{"_", maximumName}
	for _, known := range original {
		for _, proposed := range names {
			if strings.EqualFold(aws.ToString(known.RoleName), proposed) {
				return false
			}
		}
	}
	inventory := func(read context.Context, extra *types.Role) bool {
		want := append([]types.Role(nil), original...)
		if extra != nil {
			want = append(want, *extra)
		}
		sort.Slice(want, func(i, j int) bool { return aws.ToString(want[i].RoleName) < aws.ToString(want[j].RoleName) })
		listed, err := admin.ListRoles(read, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		return err == nil && rolePageFields(listed, want)
	}
	if !inventory(ctx, nil) {
		return false
	}
	for _, proposed := range names {
		_, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(proposed)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, owned := range names {
			_, err := admin.DeleteRole(clean, &iam.DeleteRoleInput{RoleName: aws.String(owned)})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
			_, err = admin.GetRole(clean, &iam.GetRoleInput{RoleName: aws.String(owned)})
			if !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		if !inventory(clean, nil) {
			passed = false
		}
	}()
	ids := []string{aws.ToString(original[0].RoleId), aws.ToString(original[1].RoleId)}
	createdFields := func(role *types.Role, name, path string) bool {
		if !roleFields(role, name, path, account, trust, 3600, nil) {
			return false
		}
		for _, id := range ids {
			if aws.ToString(role.RoleId) == id {
				return false
			}
		}
		ids = append(ids, aws.ToString(role.RoleId))
		return true
	}
	// One-character name: omitted Path defaults to /, then explicit / on a
	// recreation must have a fresh ID. No inline policies or sessions are allocated.
	for _, path := range []*string{nil, aws.String("/")} {
		created, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("_"), Path: path, AssumeRolePolicyDocument: aws.String(trust)})
		if err != nil || created == nil || !createdFields(created.Role, "_", "/") {
			return false
		}
		got, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("_")})
		if err != nil || got == nil || !sameRoleFields(got.Role, created.Role) || !inventory(ctx, created.Role) {
			return false
		}
		_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String("_")})
		if err != nil {
			return false
		}
		_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("_")})
		if !errorCode(err, "NoSuchEntity") || !inventory(ctx, nil) {
			return false
		}
	}
	for _, invalid := range []string{"", strings.Repeat("z", 65), "bad name", "bad!name", "é"} {
		_, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(invalid), AssumeRolePolicyDocument: aws.String(trust)})
		if !errorCode(err, "ValidationError") || !inventory(ctx, nil) {
			return false
		}
	}
	for _, invalid := range []string{"", "no-leading/", "/unterminated", "/space /", "/\x1f/", "/\x7f/", "/é/", "/" + strings.Repeat("x", 511) + "/"} {
		_, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("_"), Path: aws.String(invalid), AssumeRolePolicyDocument: aws.String(trust)})
		if !errorCode(err, "ValidationError") {
			return false
		}
		_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("_")})
		if !errorCode(err, "NoSuchEntity") || !inventory(ctx, nil) {
			return false
		}
	}
	maximumPath := "/" + strings.Repeat("x", 501) + "!~+,&<>\"'/"
	maximum, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(maximumName), Path: aws.String(maximumPath), AssumeRolePolicyDocument: aws.String(trust)})
	if err != nil || maximum == nil || !createdFields(maximum.Role, maximumName, maximumPath) {
		return false
	}
	got, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(strings.ToUpper(maximumName))})
	if err != nil || got == nil || !sameRoleFields(got.Role, maximum.Role) || !inventory(ctx, maximum.Role) {
		return false
	}
	for _, prefix := range []string{"/", maximumPath, strings.TrimSuffix(maximumPath, "/"), "/" + strings.Repeat("z", 511), "/\x7f"} {
		var want []types.Role
		for _, role := range append(append([]types.Role(nil), original...), *maximum.Role) {
			if strings.HasPrefix(aws.ToString(role.Path), prefix) {
				want = append(want, role)
			}
		}
		sort.Slice(want, func(i, j int) bool { return aws.ToString(want[i].RoleName) < aws.ToString(want[j].RoleName) })
		page, err := admin.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(prefix), MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(page, want) {
			return false
		}
	}
	for _, invalid := range []string{"", "no-leading", "/ ", "/\x1f", "/\u0080", "/é", "/" + strings.Repeat("x", 512)} {
		_, err := admin.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(invalid)})
		if !errorCode(err, "ValidationError") || !inventory(ctx, maximum.Role) {
			return false
		}
	}
	return true
}
