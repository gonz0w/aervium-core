// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func TestRejectedMutationKeyStateRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	first := &types.AccessKey{UserName: aws.String("synthetic"), AccessKeyId: aws.String("id-a"), CreateDate: &date, Status: types.StatusTypeActive}
	second := &types.AccessKey{UserName: aws.String("synthetic"), AccessKeyId: aws.String("id-z"), CreateDate: &date, Status: types.StatusTypeActive}
	// Creation was Active; a legitimate earlier disable establishes Inactive.
	want := []knownKey{{second, types.StatusTypeActive}, {first, types.StatusTypeInactive}}
	valid := func() *iam.ListAccessKeysOutput {
		return &iam.ListAccessKeysOutput{AccessKeyMetadata: []types.AccessKeyMetadata{
			{UserName: first.UserName, AccessKeyId: first.AccessKeyId, CreateDate: first.CreateDate, Status: types.StatusTypeInactive},
			{UserName: second.UserName, AccessKeyId: second.AccessKeyId, CreateDate: second.CreateDate, Status: types.StatusTypeActive},
		}}
	}
	if !keyListFields(valid(), want) || keyListFields(nil, want) || keyListFields(valid(), []knownKey{{nil, types.StatusTypeActive}}) {
		t.Fatal("IAM-KEY-001: valid/missing expected key state mishandled")
	}
	for _, tc := range []struct {
		name string
		edit func(*iam.ListAccessKeysOutput)
	}{
		{"status-changed", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata[0].Status = types.StatusTypeActive }},
		{"user-changed", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata[0].UserName = aws.String("other") }},
		{"id-changed", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata[0].AccessKeyId = aws.String("foreign") }},
		{"date-changed", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata[0].CreateDate = aws.Time(date.Add(time.Second)) }},
		{"key-added", func(v *iam.ListAccessKeysOutput) {
			v.AccessKeyMetadata = append(v.AccessKeyMetadata, v.AccessKeyMetadata[0])
		}},
		{"key-lost", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata = v.AccessKeyMetadata[:1] }},
		{"keys-reordered", func(v *iam.ListAccessKeysOutput) {
			v.AccessKeyMetadata[0], v.AccessKeyMetadata[1] = v.AccessKeyMetadata[1], v.AccessKeyMetadata[0]
		}},
		{"truncated", func(v *iam.ListAccessKeysOutput) { v.IsTruncated = true }},
		{"marker", func(v *iam.ListAccessKeysOutput) { v.Marker = aws.String("") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := valid()
			tc.edit(got)
			if keyListFields(got, want) {
				t.Fatal("IAM-KEY-001: mutation of known key state accepted")
			}
		})
	}
	if first.Status != types.StatusTypeActive || want[0].key != second {
		t.Fatal("IAM-KEY-001: expectation comparison modified creation/state inputs")
	}
}

func TestRejectedMutationRoleStateRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := &types.Role{RoleName: aws.String("synthetic"), RoleId: aws.String("id-role"), Arn: aws.String("arn:aws:iam::123456789012:role/synthetic"), Path: aws.String("/"), CreateDate: &date, Description: aws.String("known"), MaxSessionDuration: aws.Int32(7200), AssumeRolePolicyDocument: aws.String(url.QueryEscape("original"))}
	valid := func() *types.Role {
		got := *want
		got.AssumeRolePolicyDocument = aws.String(url.QueryEscape("legitimate replacement"))
		return &got
	}
	if !roleStateFields(valid(), want, "legitimate replacement") || roleStateFields(nil, want, "legitimate replacement") || roleStateFields(valid(), nil, "legitimate replacement") {
		t.Fatal("IAM-POLICY-002: legitimate prior trust replacement mishandled")
	}
	for _, tc := range []struct {
		name string
		edit func(*types.Role)
	}{
		{"trust-changed", func(v *types.Role) { v.AssumeRolePolicyDocument = aws.String(url.QueryEscape("original")) }},
		{"trust-invalid-encoding", func(v *types.Role) { v.AssumeRolePolicyDocument = aws.String("%zz") }},
		{"id-changed", func(v *types.Role) { v.RoleId = aws.String("foreign") }},
		{"date-changed", func(v *types.Role) { v.CreateDate = aws.Time(date.Add(time.Second)) }},
		{"description-changed", func(v *types.Role) { v.Description = nil }},
		{"duration-changed", func(v *types.Role) { v.MaxSessionDuration = aws.Int32(3600) }},
		{"unsupported-field", func(v *types.Role) { v.Tags = []types.Tag{{Key: aws.String("unexpected")}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := valid()
			tc.edit(got)
			if roleStateFields(got, want, "legitimate replacement") {
				t.Fatal("IAM-POLICY-002: mutation of known role state accepted")
			}
		})
	}
	if aws.ToString(want.AssumeRolePolicyDocument) != url.QueryEscape("original") {
		t.Fatal("IAM-POLICY-002: trust comparison modified creation input")
	}
}

func TestRejectedMutationPolicyInventoryRegressions(t *testing.T) {
	want := []knownPolicy{{"read", "submitted read text"}, {"second", "submitted second text"}}
	if !policyNamesFields([]string{"read", "second"}, false, nil, want) || !policyNamesFields(nil, false, nil, nil) {
		t.Fatal("IAM-POLICY-002: complete policy inventory rejected")
	}
	for _, names := range [][]string{nil, {"read"}, {"read", "read"}, {"second", "read"}, {"escalate", "read", "second"}} {
		if policyNamesFields(names, false, nil, want) {
			t.Fatal("IAM-POLICY-002: changed policy inventory accepted")
		}
	}
	if policyNamesFields([]string{"read", "second"}, true, nil, want) || policyNamesFields([]string{"read", "second"}, false, aws.String(""), want) {
		t.Fatal("IAM-POLICY-002: incomplete policy inventory accepted")
	}
}

func TestRejectedMutationPublicReadsFailClosed(t *testing.T) {
	// A matching mutation error alone cannot excuse a failed follow-up read.
	client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("synthetic read failure")), Request: r}, nil
	})}
	sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret"}, nil
	})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
	ctx := context.Background()
	if userPreserved(ctx, sdk, &types.User{UserName: aws.String("synthetic")}) ||
		rolePreserved(ctx, sdk, &types.Role{RoleName: aws.String("synthetic")}, "trust") ||
		keysPreserved(ctx, sdk, "synthetic", nil) ||
		userPoliciesPreserved(ctx, sdk, "synthetic", nil) ||
		rolePoliciesPreserved(ctx, sdk, "synthetic", nil) {
		t.Fatal("IAM-ATOMIC-001: failed public state read accepted")
	}
}

func TestRejectedMutationInventoryAdmission(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	user := types.User{UserName: aws.String("synthetic"), UserId: aws.String("id-user"), Path: aws.String("/"), Arn: aws.String("arn:aws:iam::123456789012:user/synthetic"), CreateDate: &date}
	role := types.Role{RoleName: aws.String("synthetic"), RoleId: aws.String("id-role"), Path: aws.String("/"), Arn: aws.String("arn:aws:iam::123456789012:role/synthetic"), CreateDate: &date, MaxSessionDuration: aws.Int32(3600), AssumeRolePolicyDocument: aws.String(url.QueryEscape("submitted trust"))}
	users := &iam.ListUsersOutput{Users: []types.User{user}}
	roles := &iam.ListRolesOutput{Roles: []types.Role{role}}
	if !userInventoryContains(users, &user) || !roleInventoryContains(roles, &role) || userInventoryContains(users, nil) || roleInventoryContains(roles, nil) {
		t.Fatal("IAM-ATOMIC-001: valid or missing known inventory object mishandled")
	}
	for _, before := range []*iam.ListUsersOutput{
		nil, {}, {Users: []types.User{user}, IsTruncated: true}, {Users: []types.User{user}, Marker: aws.String("")}, {Users: []types.User{user, user}},
	} {
		if userInventoryContains(before, &user) {
			t.Fatal("IAM-USER-001: absent, partial or duplicate known baseline accepted")
		}
	}
	for _, before := range []*iam.ListRolesOutput{
		nil, {}, {Roles: []types.Role{role}, IsTruncated: true}, {Roles: []types.Role{role}, Marker: aws.String("")}, {Roles: []types.Role{role, role}},
	} {
		if roleInventoryContains(before, &role) {
			t.Fatal("IAM-ROLE-001: absent, partial or duplicate known baseline accepted")
		}
	}
	changedUser, changedRole := user, role
	changedUser.UserId, changedRole.RoleId = aws.String("changed"), aws.String("changed")
	if userInventoryContains(&iam.ListUsersOutput{Users: []types.User{changedUser}}, &user) || roleInventoryContains(&iam.ListRolesOutput{Roles: []types.Role{changedRole}}, &role) {
		t.Fatal("IAM-ID-001: baseline with changed known identity accepted")
	}
}

func TestRejectedMutationRoleInventoryRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	original := types.Role{RoleName: aws.String("a"), RoleId: aws.String("id-a"), Arn: aws.String("arn:aws:iam::123456789012:role/a"), Path: aws.String("/"), CreateDate: &date, MaxSessionDuration: aws.Int32(3600), AssumeRolePolicyDocument: aws.String(url.QueryEscape("submitted trust"))}
	peer := original
	peer.RoleName, peer.RoleId, peer.Arn = aws.String("z"), aws.String("id-z"), aws.String("arn:aws:iam::123456789012:role/z")
	want := []types.Role{original, peer}
	valid := func() *iam.ListRolesOutput { return &iam.ListRolesOutput{Roles: append([]types.Role(nil), want...)} }
	if !rolePageFields(valid(), want) || !rolePageFields(&iam.ListRolesOutput{}, nil) || rolePageFields(nil, want) {
		t.Fatal("IAM-ROLE-001: complete role inventory mishandled")
	}
	for _, tc := range []struct {
		name string
		edit func(*iam.ListRolesOutput)
	}{
		{"allocation", func(v *iam.ListRolesOutput) { v.Roles = append(v.Roles, peer) }},
		{"deletion", func(v *iam.ListRolesOutput) { v.Roles = v.Roles[:1] }},
		{"duplicate", func(v *iam.ListRolesOutput) { v.Roles[1] = v.Roles[0] }},
		{"order", func(v *iam.ListRolesOutput) { v.Roles[0], v.Roles[1] = v.Roles[1], v.Roles[0] }},
		{"survivor-id", func(v *iam.ListRolesOutput) { v.Roles[1].RoleId = aws.String("changed") }},
		{"survivor-trust", func(v *iam.ListRolesOutput) { v.Roles[1].AssumeRolePolicyDocument = aws.String("changed") }},
		{"truncated", func(v *iam.ListRolesOutput) { v.IsTruncated = true }},
		{"marker", func(v *iam.ListRolesOutput) { v.Marker = aws.String("") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := valid()
			tc.edit(got)
			if rolePageFields(got, want) {
				t.Fatal("IAM-ROLE-001: changed or partial role inventory accepted")
			}
		})
	}
}
