// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func TestUserFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := types.User{UserName: aws.String("reader"), Path: aws.String("/lab/"),
		UserId: aws.String("synthetic-user-id"), Arn: aws.String("arn:aws:iam::123456789012:user/lab/reader"), CreateDate: &date}
	if !userFields(&want, "reader", "/lab/", "123456789012") || !sameUserFields(&want, &want) {
		t.Fatal("IAM-USER-001: correct fields rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.User)
	}{
		{"name", func(v *types.User) { v.UserName = aws.String("other") }},
		{"path", func(v *types.User) { v.Path = aws.String("/") }},
		{"arn", func(v *types.User) { v.Arn = aws.String("arn:aws:iam::999999999999:user/lab/reader") }},
		{"id", func(v *types.User) { v.UserId = aws.String("different-id") }},
		{"missing-date", func(v *types.User) { v.CreateDate = nil }},
		{"changed-date", func(v *types.User) { v.CreateDate = aws.Time(date.Add(time.Second)) }},
		{"unsupported-tags", func(v *types.User) { v.Tags = []types.Tag{{Key: aws.String("unexpected")}} }},
		{"unsupported-boundary", func(v *types.User) { v.PermissionsBoundary = &types.AttachedPermissionsBoundary{} }},
		{"unsupported-password-date", func(v *types.User) { v.PasswordLastUsed = &date }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := want
			tc.mutate(&got)
			if sameUserFields(&got, &want) {
				t.Fatal("IAM-USER-001: corrupted read/list field accepted")
			}
		})
	}
	if sameUserFields(nil, &want) || sameUserFields(&want, nil) || userFields(nil, "reader", "/lab/", "123456789012") {
		t.Fatal("IAM-USER-001: missing user accepted")
	}
}

func TestUserCreationFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := types.User{UserName: aws.String("reader"), Path: aws.String("/lab/"),
		UserId: aws.String("new-synthetic-id"), Arn: aws.String("arn:aws:iam::123456789012:user/lab/reader"), CreateDate: &date}
	if !userFields(&want, "reader", "/lab/", "123456789012") {
		t.Fatal("IAM-ID-001: complete creation fields rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.User)
	}{
		{"missing-name", func(v *types.User) { v.UserName = nil }},
		{"wrong-name", func(v *types.User) { v.UserName = aws.String("other") }},
		{"missing-path", func(v *types.User) { v.Path = nil }},
		{"wrong-path", func(v *types.User) { v.Path = aws.String("/") }},
		{"missing-id", func(v *types.User) { v.UserId = nil }},
		{"empty-id", func(v *types.User) { v.UserId = aws.String("") }},
		{"missing-arn", func(v *types.User) { v.Arn = nil }},
		{"wrong-account", func(v *types.User) { v.Arn = aws.String("arn:aws:iam::999999999999:user/lab/reader") }},
		{"missing-date", func(v *types.User) { v.CreateDate = nil }},
		{"zero-date", func(v *types.User) { v.CreateDate = aws.Time(time.Time{}) }},
		{"non-utc-date", func(v *types.User) { v.CreateDate = aws.Time(date.In(time.FixedZone("synthetic", 3600))) }},
		{"unsupported-tags", func(v *types.User) { v.Tags = []types.Tag{{Key: aws.String("unexpected")}} }},
		{"unsupported-boundary", func(v *types.User) { v.PermissionsBoundary = &types.AttachedPermissionsBoundary{} }},
		{"unsupported-password-date", func(v *types.User) { v.PasswordLastUsed = &date }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := want
			tc.mutate(&got)
			if userFields(&got, "reader", "/lab/", "123456789012") {
				t.Fatal("IAM-ID-001: corrupt creation fields accepted")
			}
		})
	}
}

func TestCallerIdentityFieldRegressions(t *testing.T) {
	for _, tc := range []struct{ name, id, arn string }{
		{"bootstrap", "known-bootstrap-id", "arn:aws:iam::123456789012:user/bootstrap"},
		{"user", "known-user-id", "arn:aws:iam::123456789012:user/lab/reader"},
		{"session", "known-role-id:session", "arn:aws:sts::123456789012:assumed-role/reader/session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := sts.GetCallerIdentityOutput{Account: aws.String("123456789012"), UserId: aws.String(tc.id), Arn: aws.String(tc.arn)}
			if !callerIdentityFields(&want, "123456789012", tc.id, tc.arn) || callerIdentityFields(nil, "123456789012", tc.id, tc.arn) {
				t.Fatal("STS-IDENTITY-001: correct/missing identity handling failed")
			}
			for _, mutation := range []struct {
				name   string
				mutate func(*sts.GetCallerIdentityOutput)
			}{
				{"missing-account", func(v *sts.GetCallerIdentityOutput) { v.Account = nil }},
				{"wrong-account", func(v *sts.GetCallerIdentityOutput) { v.Account = aws.String("999999999999") }},
				{"missing-id", func(v *sts.GetCallerIdentityOutput) { v.UserId = nil }},
				{"wrong-id", func(v *sts.GetCallerIdentityOutput) { v.UserId = aws.String("different-identity") }},
				{"missing-arn", func(v *sts.GetCallerIdentityOutput) { v.Arn = nil }},
				{"wrong-arn", func(v *sts.GetCallerIdentityOutput) { v.Arn = aws.String("arn:aws:iam::123456789012:user/other") }},
			} {
				t.Run(mutation.name, func(t *testing.T) {
					got := want
					mutation.mutate(&got)
					if callerIdentityFields(&got, "123456789012", tc.id, tc.arn) {
						t.Fatal("STS-IDENTITY-001: corrupt identity fields accepted")
					}
				})
			}
		})
	}
	if callerIdentityFields(&sts.GetCallerIdentityOutput{}, "", "", "") {
		t.Fatal("STS-IDENTITY-001: missing expected identity accepted")
	}
}

func TestRoleFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := types.Role{RoleName: aws.String("reader"), Path: aws.String("/lab/"),
		RoleId: aws.String("synthetic-role-id"), Arn: aws.String("arn:aws:iam::123456789012:role/lab/reader"),
		CreateDate: &date, Description: aws.String("description"), MaxSessionDuration: aws.Int32(7200),
		AssumeRolePolicyDocument: aws.String(url.QueryEscape(`{"Version":"2012-10-17"}`))}
	if !sameRoleFields(&want, &want) {
		t.Fatal("IAM-ROLE-001: correct fields rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.Role)
	}{
		{"name", func(v *types.Role) { v.RoleName = aws.String("other") }},
		{"path", func(v *types.Role) { v.Path = aws.String("/") }},
		{"arn", func(v *types.Role) { v.Arn = aws.String("foreign-arn") }},
		{"id", func(v *types.Role) { v.RoleId = aws.String("different-id") }},
		{"missing-date", func(v *types.Role) { v.CreateDate = nil }},
		{"changed-date", func(v *types.Role) { v.CreateDate = aws.Time(date.Add(time.Second)) }},
		{"trust", func(v *types.Role) { v.AssumeRolePolicyDocument = aws.String("different-policy") }},
		{"description", func(v *types.Role) { v.Description = aws.String("different") }},
		{"missing-description", func(v *types.Role) { v.Description = nil }},
		{"duration", func(v *types.Role) { v.MaxSessionDuration = aws.Int32(3600) }},
		{"missing-duration", func(v *types.Role) { v.MaxSessionDuration = nil }},
		{"unsupported-tags", func(v *types.Role) { v.Tags = []types.Tag{{Key: aws.String("unexpected")}} }},
		{"unsupported-boundary", func(v *types.Role) { v.PermissionsBoundary = &types.AttachedPermissionsBoundary{} }},
		{"unsupported-last-used", func(v *types.Role) { v.RoleLastUsed = &types.RoleLastUsed{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := want
			tc.mutate(&got)
			if sameRoleFields(&got, &want) {
				t.Fatal("IAM-ROLE-001: corrupted read/list field accepted")
			}
		})
	}
	want.Description = nil
	if !sameRoleFields(&want, &want) || sameRoleFields(nil, &want) || sameRoleFields(&want, nil) {
		t.Fatal("IAM-ROLE-001: optional-description or missing-role handling failed")
	}
}

func TestAccessKeyFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := types.AccessKey{UserName: aws.String("reader"), AccessKeyId: aws.String(strings.Repeat("K", 20)),
		SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date}
	if !accessKeyFields(&want, "reader") || accessKeyFields(nil, "reader") {
		t.Fatal("IAM-KEY-001: correct/missing key handling failed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.AccessKey)
	}{
		{"name", func(v *types.AccessKey) { v.UserName = aws.String("other") }},
		{"missing-id", func(v *types.AccessKey) { v.AccessKeyId = nil }},
		{"short-id", func(v *types.AccessKey) { v.AccessKeyId = aws.String("short") }},
		{"missing-secret", func(v *types.AccessKey) { v.SecretAccessKey = nil }},
		{"short-secret", func(v *types.AccessKey) { v.SecretAccessKey = aws.String("short") }},
		{"status", func(v *types.AccessKey) { v.Status = types.StatusTypeInactive }},
		{"date", func(v *types.AccessKey) { v.CreateDate = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := want
			tc.mutate(&got)
			if accessKeyFields(&got, "reader") {
				t.Fatal("IAM-KEY-001: incorrect creation fields accepted")
			}
		})
	}
	metadata := types.AccessKeyMetadata{UserName: want.UserName, AccessKeyId: want.AccessKeyId, Status: want.Status, CreateDate: &date}
	if !keyMetadataFields(metadata, &want) || keyMetadataFields(metadata, nil) {
		t.Fatal("IAM-KEY-001: correct/missing metadata expectation handling failed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.AccessKeyMetadata)
	}{
		{"name", func(v *types.AccessKeyMetadata) { v.UserName = aws.String("other") }},
		{"id", func(v *types.AccessKeyMetadata) { v.AccessKeyId = aws.String("different-id") }},
		{"status", func(v *types.AccessKeyMetadata) { v.Status = types.StatusTypeInactive }},
		{"date", func(v *types.AccessKeyMetadata) { v.CreateDate = aws.Time(date.Add(time.Second)) }},
	} {
		t.Run("metadata-"+tc.name, func(t *testing.T) {
			got := metadata
			tc.mutate(&got)
			if keyMetadataFields(got, &want) {
				t.Fatal("IAM-KEY-001: incorrect list metadata accepted")
			}
		})
	}
}

func TestRolePolicyFieldRegressions(t *testing.T) {
	document := "{\n  \"Version\": \"2012-10-17\"\n}"
	want := iam.GetRolePolicyOutput{RoleName: aws.String("reader"), PolicyName: aws.String("read"), PolicyDocument: aws.String(url.QueryEscape(document))}
	if !rolePolicyFields(&want, "reader", "read", document) || rolePolicyFields(nil, "reader", "read", document) {
		t.Fatal("IAM-ROLE-001: correct/missing policy handling failed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*iam.GetRolePolicyOutput)
	}{
		{"role-name", func(v *iam.GetRolePolicyOutput) { v.RoleName = aws.String("other") }},
		{"policy-name", func(v *iam.GetRolePolicyOutput) { v.PolicyName = aws.String("other") }},
		{"missing-policy-name", func(v *iam.GetRolePolicyOutput) { v.PolicyName = nil }},
		{"document", func(v *iam.GetRolePolicyOutput) { v.PolicyDocument = aws.String("different") }},
		{"invalid-encoding", func(v *iam.GetRolePolicyOutput) { v.PolicyDocument = aws.String("%zz") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := want
			tc.mutate(&got)
			if rolePolicyFields(&got, "reader", "read", document) {
				t.Fatal("IAM-ROLE-001: incorrect policy field accepted")
			}
		})
	}
}

func TestCreateDateRegressions(t *testing.T) {
	zero := time.Time{}
	local := time.Date(2026, 10, 4, 0, 0, 0, 0, time.FixedZone("offset", 3600))
	if validCreateDate(nil) || validCreateDate(&zero) || validCreateDate(&local) {
		t.Fatal("M1-QUERY-001: missing, zero or non-UTC date accepted")
	}
}

func TestUserPolicyFieldRegressions(t *testing.T) {
	document := `{"Version":"2012-10-17"}`
	want := iam.GetUserPolicyOutput{UserName: aws.String("reader"), PolicyName: aws.String("read"), PolicyDocument: aws.String(url.QueryEscape(document))}
	if !userPolicyFields(&want, "reader", "read", document) || userPolicyFields(nil, "reader", "read", document) {
		t.Fatal("IAM-USER-001: user policy admission failed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*iam.GetUserPolicyOutput)
	}{
		{"user", func(v *iam.GetUserPolicyOutput) { v.UserName = aws.String("other") }},
		{"policy", func(v *iam.GetUserPolicyOutput) { v.PolicyName = nil }},
		{"document", func(v *iam.GetUserPolicyOutput) { v.PolicyDocument = aws.String("different") }},
		{"encoding", func(v *iam.GetUserPolicyOutput) { v.PolicyDocument = aws.String("%zz") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := want
			tc.mutate(&got)
			if userPolicyFields(&got, "reader", "read", document) {
				t.Fatal("IAM-USER-001: corrupted user policy accepted")
			}
		})
	}
}

func TestPolicyPageFieldRegressions(t *testing.T) {
	if !policyPageFields([]string{"read"}, aws.String("synthetic-marker"), true, "read", true) ||
		!policyPageFields([]string{"read"}, nil, false, "read", false) {
		t.Fatal("IAM-PAGE-001: valid policy page rejected")
	}
	for _, tc := range []struct {
		name            string
		names           []string
		marker          *string
		truncated, more bool
	}{
		{"wrong-name", []string{"other"}, nil, false, false},
		{"missing-name", nil, nil, false, false},
		{"duplicate-name", []string{"read", "read"}, nil, false, false},
		{"missing-next-marker", []string{"read"}, nil, true, true},
		{"empty-next-marker", []string{"read"}, aws.String(""), true, true},
		{"unexpected-final-marker", []string{"read"}, aws.String("marker"), false, false},
		{"empty-final-marker", []string{"read"}, aws.String(""), false, false},
		{"wrong-truncated", []string{"read"}, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if policyPageFields(tc.names, tc.marker, tc.truncated, "read", tc.more) {
				t.Fatal("IAM-PAGE-001: corrupted policy page accepted")
			}
		})
	}
}

func TestKeyPageFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := types.AccessKey{UserName: aws.String("reader"), AccessKeyId: aws.String("synthetic-id"), Status: types.StatusTypeActive, CreateDate: &date}
	makePage := func() *iam.ListAccessKeysOutput {
		return &iam.ListAccessKeysOutput{AccessKeyMetadata: []types.AccessKeyMetadata{{UserName: want.UserName, AccessKeyId: want.AccessKeyId, Status: want.Status, CreateDate: want.CreateDate}}, IsTruncated: true, Marker: aws.String("synthetic-marker")}
	}
	if !keyPageFields(makePage(), &want, true) || keyPageFields(nil, &want, true) || keyPageFields(makePage(), nil, true) {
		t.Fatal("IAM-PAGE-001: key page admission failed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*iam.ListAccessKeysOutput)
	}{
		{"wrong-key", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata[0].AccessKeyId = aws.String("other") }},
		{"wrong-date", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata[0].CreateDate = nil }},
		{"missing-item", func(v *iam.ListAccessKeysOutput) { v.AccessKeyMetadata = nil }},
		{"duplicate-item", func(v *iam.ListAccessKeysOutput) {
			v.AccessKeyMetadata = append(v.AccessKeyMetadata, v.AccessKeyMetadata[0])
		}},
		{"missing-marker", func(v *iam.ListAccessKeysOutput) { v.Marker = nil }},
		{"truncated", func(v *iam.ListAccessKeysOutput) { v.IsTruncated = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := makePage()
			tc.mutate(got)
			if keyPageFields(got, &want, true) {
				t.Fatal("IAM-PAGE-001: corrupted key page accepted")
			}
		})
	}
	last := makePage()
	last.IsTruncated, last.Marker = false, nil
	if !keyPageFields(last, &want, false) {
		t.Fatal("IAM-PAGE-001: valid final key page rejected")
	}
	last.Marker = aws.String("")
	if keyPageFields(last, &want, false) {
		t.Fatal("IAM-PAGE-001: unexpected final key marker accepted")
	}
}

func TestRoleDefaultFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	trust := `{"Version":"2012-10-17"}`
	want := types.Role{RoleName: aws.String("reader"), Path: aws.String("/"), Arn: aws.String("arn:aws:iam::123456789012:role/reader"), RoleId: aws.String("synthetic-role"), CreateDate: &date, MaxSessionDuration: aws.Int32(3600), AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust))}
	if !roleFields(&want, "reader", "/", "123456789012", trust, 3600, nil) || roleFields(nil, "reader", "/", "123456789012", trust, 3600, nil) {
		t.Fatal("IAM-ROLE-001: default role fields rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.Role)
	}{
		{"empty-description-instead-of-omitted", func(v *types.Role) { v.Description = aws.String("") }},
		{"missing-duration", func(v *types.Role) { v.MaxSessionDuration = nil }},
		{"wrong-duration", func(v *types.Role) { v.MaxSessionDuration = aws.Int32(7200) }},
		{"wrong-path", func(v *types.Role) { v.Path = aws.String("/other/") }},
		{"wrong-arn", func(v *types.Role) { v.Arn = aws.String("foreign") }},
		{"missing-id", func(v *types.Role) { v.RoleId = nil }},
		{"bad-policy-encoding", func(v *types.Role) { v.AssumeRolePolicyDocument = aws.String("%zz") }},
		{"missing-date", func(v *types.Role) { v.CreateDate = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := want
			tc.mutate(&got)
			if roleFields(&got, "reader", "/", "123456789012", trust, 3600, nil) {
				t.Fatal("IAM-ROLE-001: corrupted default role accepted")
			}
		})
	}
	want.Description = aws.String("")
	if !roleFields(&want, "reader", "/", "123456789012", trust, 3600, aws.String("")) {
		t.Fatal("IAM-ROLE-001: explicit empty description rejected")
	}
}
