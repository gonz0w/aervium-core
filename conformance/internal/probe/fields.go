// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// These checks compare decoded public SDK fields. Generated values remain in
// memory; reports publish only the existing stable case IDs and booleans.
func validCreateDate(value *time.Time) bool {
	if value == nil || value.IsZero() {
		return false
	}
	_, offset := value.Zone()
	return offset == 0
}

func sameCreateDate(got, want *time.Time) bool {
	return validCreateDate(got) && validCreateDate(want) && got.Equal(*want)
}

func userFields(user *types.User, name, path, account string) bool {
	return user != nil && aws.ToString(user.UserName) == name &&
		aws.ToString(user.Path) == path && aws.ToString(user.UserId) != "" &&
		aws.ToString(user.Arn) == "arn:aws:iam::"+account+":user"+path+name &&
		validCreateDate(user.CreateDate) && user.PermissionsBoundary == nil &&
		user.PasswordLastUsed == nil && len(user.Tags) == 0
}

func sameUserFields(got, want *types.User) bool {
	return got != nil && want != nil && aws.ToString(got.UserName) == aws.ToString(want.UserName) &&
		aws.ToString(got.Path) == aws.ToString(want.Path) && aws.ToString(got.UserId) == aws.ToString(want.UserId) &&
		aws.ToString(got.Arn) == aws.ToString(want.Arn) && sameCreateDate(got.CreateDate, want.CreateDate) &&
		got.PermissionsBoundary == nil && got.PasswordLastUsed == nil && len(got.Tags) == 0
}

func sameRoleFields(got, want *types.Role) bool {
	return got != nil && want != nil && aws.ToString(got.RoleName) == aws.ToString(want.RoleName) &&
		aws.ToString(got.Path) == aws.ToString(want.Path) && aws.ToString(got.RoleId) == aws.ToString(want.RoleId) &&
		aws.ToString(got.Arn) == aws.ToString(want.Arn) && sameCreateDate(got.CreateDate, want.CreateDate) &&
		aws.ToString(got.AssumeRolePolicyDocument) == aws.ToString(want.AssumeRolePolicyDocument) &&
		(got.Description == nil) == (want.Description == nil) && aws.ToString(got.Description) == aws.ToString(want.Description) &&
		got.MaxSessionDuration != nil && want.MaxSessionDuration != nil && aws.ToInt32(got.MaxSessionDuration) == aws.ToInt32(want.MaxSessionDuration) &&
		got.PermissionsBoundary == nil && got.RoleLastUsed == nil && len(got.Tags) == 0
}

func accessKeyFields(key *types.AccessKey, name string) bool {
	return key != nil && aws.ToString(key.UserName) == name && len(aws.ToString(key.AccessKeyId)) == 20 &&
		len(aws.ToString(key.SecretAccessKey)) == 40 && key.Status == types.StatusTypeActive && validCreateDate(key.CreateDate)
}

func callerIdentityFields(out *sts.GetCallerIdentityOutput, account, id, arn string) bool {
	return out != nil && account != "" && id != "" && arn != "" &&
		aws.ToString(out.Account) == account && aws.ToString(out.UserId) == id && aws.ToString(out.Arn) == arn
}

func keyMetadataFields(got types.AccessKeyMetadata, want *types.AccessKey) bool {
	return want != nil && aws.ToString(got.UserName) == aws.ToString(want.UserName) &&
		aws.ToString(got.AccessKeyId) == aws.ToString(want.AccessKeyId) && got.Status == want.Status &&
		sameCreateDate(got.CreateDate, want.CreateDate)
}

func rolePolicyFields(got *iam.GetRolePolicyOutput, role, policy, document string) bool {
	if got == nil {
		return false
	}
	decoded, err := url.QueryUnescape(aws.ToString(got.PolicyDocument))
	return err == nil && decoded == document && aws.ToString(got.RoleName) == role && aws.ToString(got.PolicyName) == policy
}

func userPolicyFields(got *iam.GetUserPolicyOutput, user, policy, document string) bool {
	if got == nil {
		return false
	}
	decoded, err := url.QueryUnescape(aws.ToString(got.PolicyDocument))
	return err == nil && decoded == document && aws.ToString(got.UserName) == user && aws.ToString(got.PolicyName) == policy
}

func policyPageFields(names []string, marker *string, truncated bool, want string, more bool) bool {
	return len(names) == 1 && names[0] == want && truncated == more &&
		((more && aws.ToString(marker) != "") || (!more && marker == nil))
}

func keyPageFields(got *iam.ListAccessKeysOutput, want *types.AccessKey, more bool) bool {
	return got != nil && len(got.AccessKeyMetadata) == 1 && keyMetadataFields(got.AccessKeyMetadata[0], want) &&
		got.IsTruncated == more && ((more && aws.ToString(got.Marker) != "") || (!more && got.Marker == nil))
}

func userPageFields(got *iam.ListUsersOutput, want []types.User, more bool) bool {
	if got == nil || len(got.Users) != len(want) || got.IsTruncated != more ||
		(more && aws.ToString(got.Marker) == "") || (!more && got.Marker != nil) {
		return false
	}
	for i := range want {
		if !sameUserFields(&got.Users[i], &want[i]) {
			return false
		}
	}
	return true
}

func roleFields(role *types.Role, name, path, account, trust string, duration int32, description *string) bool {
	if role == nil {
		return false
	}
	decoded, err := url.QueryUnescape(aws.ToString(role.AssumeRolePolicyDocument))
	return err == nil && decoded == trust && aws.ToString(role.RoleName) == name &&
		aws.ToString(role.Path) == path && aws.ToString(role.Arn) == "arn:aws:iam::"+account+":role"+path+name &&
		aws.ToString(role.RoleId) != "" && validCreateDate(role.CreateDate) &&
		role.MaxSessionDuration != nil && aws.ToInt32(role.MaxSessionDuration) == duration &&
		(role.Description == nil) == (description == nil) && aws.ToString(role.Description) == aws.ToString(description) &&
		role.PermissionsBoundary == nil && role.RoleLastUsed == nil && len(role.Tags) == 0
}

// Expiration is serialized to whole UTC seconds. Bound it by the client-observed
// call interval and requested duration rather than by a later time.Until call.
func sessionFields(out *sts.AssumeRoleOutput, account, roleName, roleID, name string, duration int32, started, finished time.Time) bool {
	if out == nil || out.Credentials == nil || out.AssumedRoleUser == nil ||
		started.IsZero() || finished.IsZero() || finished.Before(started) || duration < 900 || duration > 43200 {
		return false
	}
	credentials := out.Credentials
	if !validCreateDate(credentials.Expiration) {
		return false
	}
	lifetime := time.Duration(duration) * time.Second
	return len(aws.ToString(credentials.AccessKeyId)) == 20 &&
		len(aws.ToString(credentials.SecretAccessKey)) == 40 && len(aws.ToString(credentials.SessionToken)) >= 40 &&
		!credentials.Expiration.Before(started.Truncate(time.Second).Add(lifetime)) &&
		!credentials.Expiration.After(finished.Add(lifetime)) &&
		aws.ToString(out.AssumedRoleUser.AssumedRoleId) == roleID+":"+name &&
		aws.ToString(out.AssumedRoleUser.Arn) == "arn:aws:sts::"+account+":assumed-role/"+roleName+"/"+name &&
		legacyPackedPolicySizeIsZero(out) && out.SessionTokenSize == nil &&
		out.SessionTokenUtilization == nil && out.SourceIdentity == nil
}

func distinctSessionCredentials(got, previous *sts.AssumeRoleOutput) bool {
	if got == nil || previous == nil || got.Credentials == nil || previous.Credentials == nil {
		return false
	}
	a, b := got.Credentials, previous.Credentials
	return aws.ToString(a.AccessKeyId) != "" && aws.ToString(b.AccessKeyId) != "" &&
		aws.ToString(a.AccessKeyId) != aws.ToString(b.AccessKeyId) &&
		aws.ToString(a.SecretAccessKey) != "" && aws.ToString(b.SecretAccessKey) != "" &&
		aws.ToString(a.SecretAccessKey) != aws.ToString(b.SecretAccessKey) &&
		aws.ToString(a.SessionToken) != "" && aws.ToString(b.SessionToken) != "" &&
		aws.ToString(a.SessionToken) != aws.ToString(b.SessionToken)
}
