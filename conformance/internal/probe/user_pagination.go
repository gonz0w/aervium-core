// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// A fixed three-page walk avoids an unbounded paginator if a server repeats a
// cursor. Temporary users and opaque markers stay in memory and use public APIs.
func checkUserPagination(ctx context.Context, sdk *iam.Client, original *types.User, name, path, account string) (passed bool) {
	if !userFields(original, name, path, account) {
		return false
	}
	want := []types.User{*original}
	var attempted []string
	defer func() {
		for i := len(attempted) - 1; i >= 0; i-- {
			_, err := sdk.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String(attempted[i])})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		// Also prove restoration after a rejected/malformed intermediate response.
		restored, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path)})
		if err != nil || !userPageFields(restored, []types.User{*original}, false) {
			passed = false
		}
	}()
	initial, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1)})
	if err != nil || !userPageFields(initial, want, false) {
		return false
	}
	// Creation order differs from display-name order; one child path verifies
	// prefix matching. Bootstrap remains outside this unique run prefix.
	for _, entry := range []struct{ name, path string }{{name + "-z", path + "nested/"}, {name + "-a", path}} {
		_, err := sdk.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(entry.name)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
		// Register after proving absence, before mutation: a malformed successful
		// create response may still represent a committed allocation.
		attempted = append(attempted, entry.name)
		created, err := sdk.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(entry.name), Path: aws.String(entry.path)})
		if err != nil || created == nil || !userFields(created.User, entry.name, entry.path, account) {
			return false
		}
		for _, known := range want {
			if aws.ToString(known.UserId) == aws.ToString(created.User.UserId) {
				return false
			}
		}
		want = append(want, *created.User)
	}
	want[1], want[2] = want[2], want[1]
	var marker, firstMarker *string
	seen := map[string]bool{}
	for i := range want {
		page, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1), Marker: marker})
		more := i < len(want)-1
		if err != nil || !userPageFields(page, want[i:i+1], more) {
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
		all, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), MaxItems: size})
		if err != nil || !userPageFields(all, want, false) {
			return false
		}
	}
	empty, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path + "empty/")})
	if err != nil || !userPageFields(empty, nil, false) {
		return false
	}
	for _, input := range []*iam.ListUsersInput{
		{PathPrefix: aws.String(path + "nested/"), Marker: firstMarker},
		{PathPrefix: aws.String(path), Marker: aws.String(aws.ToString(firstMarker) + "!")},
		{PathPrefix: aws.String(path), MaxItems: aws.Int32(1001)},
	} {
		_, err := sdk.ListUsers(ctx, input)
		if !errorCode(err, "ValidationError") {
			return false
		}
	}
	_, err = sdk.ListRoles(ctx, &iam.ListRolesInput{PathPrefix: aws.String(path), Marker: firstMarker})
	if !errorCode(err, "ValidationError") {
		return false
	}
	// Resume a fresh first-page cursor after deleting an unseen user and
	// inserting a replacement. Exercise live ordered developer pages without
	// assuming a snapshot; the marker remains opaque to this client.
	first, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1)})
	if err != nil || !userPageFields(first, want[:1], true) {
		return false
	}
	_, err = sdk.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String(name + "-a")})
	if err != nil {
		return false
	}
	_, err = sdk.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name + "-a")})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	_, err = sdk.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name + "-m")})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	attempted = append(attempted, name+"-m")
	created, err := sdk.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(name + "-m"), Path: aws.String(path)})
	if err != nil || created == nil || !userFields(created.User, name+"-m", path, account) {
		return false
	}
	for _, known := range want {
		if aws.ToString(known.UserId) == aws.ToString(created.User.UserId) {
			return false
		}
	}
	want[1] = *created.User
	next, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1), Marker: first.Marker})
	if err != nil || !userPageFields(next, want[1:2], true) || aws.ToString(next.Marker) == aws.ToString(first.Marker) {
		return false
	}
	last, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path), MaxItems: aws.Int32(1), Marker: next.Marker})
	if err != nil || !userPageFields(last, want[2:], false) {
		return false
	}
	current, err := sdk.ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String(path)})
	return err == nil && userPageFields(current, want, false)
}
