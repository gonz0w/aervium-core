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
func checkUserCreateBounds(ctx context.Context, admin *iam.Client, original []types.User, name, account string) (passed bool) {
	if admin == nil || len(original) != 2 || len(name) < 1 || len(name) > 54 {
		return false
	}
	maximumName := name + strings.Repeat("A", 54-len(name)) + "_+=,.@-A09"
	names := []string{"_", maximumName}
	for _, known := range original {
		for _, proposed := range names {
			if strings.EqualFold(aws.ToString(known.UserName), proposed) {
				return false
			}
		}
	}
	inventory := func(read context.Context, extra *types.User) bool {
		want := append([]types.User(nil), original...)
		if extra != nil {
			want = append(want, *extra)
		}
		sort.Slice(want, func(i, j int) bool { return aws.ToString(want[i].UserName) < aws.ToString(want[j].UserName) })
		listed, err := admin.ListUsers(read, &iam.ListUsersInput{MaxItems: aws.Int32(1000)})
		return err == nil && userPageFields(listed, want, false)
	}
	if !inventory(ctx, nil) {
		return false
	}
	for _, proposed := range names {
		_, err := admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(proposed)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, owned := range names {
			_, err := admin.DeleteUser(clean, &iam.DeleteUserInput{UserName: aws.String(owned)})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
			_, err = admin.GetUser(clean, &iam.GetUserInput{UserName: aws.String(owned)})
			if !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		if !inventory(clean, nil) {
			passed = false
		}
	}()
	ids := []string{aws.ToString(original[0].UserId), aws.ToString(original[1].UserId)}
	createdFields := func(user *types.User, name, path string) bool {
		if !userFields(user, name, path, account) {
			return false
		}
		for _, id := range ids {
			if aws.ToString(user.UserId) == id {
				return false
			}
		}
		ids = append(ids, aws.ToString(user.UserId))
		return true
	}
	// One-character name: omitted Path defaults to /, then explicit / on a
	// recreation must have a fresh ID. Neither user receives a key or policy.
	for _, path := range []*string{nil, aws.String("/")} {
		created, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("_"), Path: path})
		if err != nil || created == nil || !createdFields(created.User, "_", "/") {
			return false
		}
		got, err := admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("_")})
		if err != nil || got == nil || !sameUserFields(got.User, created.User) || !inventory(ctx, created.User) {
			return false
		}
		_, err = admin.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String("_")})
		if err != nil {
			return false
		}
		_, err = admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("_")})
		if !errorCode(err, "NoSuchEntity") || !inventory(ctx, nil) {
			return false
		}
	}
	for _, invalid := range []string{"", strings.Repeat("z", 65), "bad name", "bad!name", "é"} {
		_, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(invalid)})
		if !errorCode(err, "ValidationError") || !inventory(ctx, nil) {
			return false
		}
	}
	for _, invalid := range []string{"", "no-leading/", "/unterminated", "/space /", "/\x1f/", "/\x7f/", "/é/", "/" + strings.Repeat("x", 511) + "/"} {
		_, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("_"), Path: aws.String(invalid)})
		if !errorCode(err, "ValidationError") {
			return false
		}
		_, err = admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String("_")})
		if !errorCode(err, "NoSuchEntity") || !inventory(ctx, nil) {
			return false
		}
	}
	maximumPath := "/" + strings.Repeat("x", 501) + "!~+,&<>\"'/"
	maximum, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(maximumName), Path: aws.String(maximumPath)})
	if err != nil || maximum == nil || !createdFields(maximum.User, maximumName, maximumPath) {
		return false
	}
	got, err := admin.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(strings.ToUpper(maximumName))})
	if err != nil || got == nil || !sameUserFields(got.User, maximum.User) || !inventory(ctx, maximum.User) {
		return false
	}
	for _, prefix := range []string{"/", maximumPath, strings.TrimSuffix(maximumPath, "/"), "/" + strings.Repeat("z", 511), "/\x7f"} {
		var want []types.User
		for _, user := range append(append([]types.User(nil), original...), *maximum.User) {
			if strings.HasPrefix(aws.ToString(user.Path), prefix) {
				want = append(want, user)
			}
		}
		sort.Slice(want, func(i, j int) bool { return aws.ToString(want[i].UserName) < aws.ToString(want[j].UserName) })
		page, err := admin.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(prefix), MaxItems: aws.Int32(1000)})
		if err != nil || !userPageFields(page, want, false) {
			return false
		}
	}
	for _, invalid := range []string{"", "no-leading", "/ ", "/\x1f", "/\u0080", "/é", "/" + strings.Repeat("x", 512)} {
		_, err := admin.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(invalid)})
		if !errorCode(err, "ValidationError") || !inventory(ctx, maximum.User) {
			return false
		}
	}
	return true
}
