// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// One absent name is allocated twice, sequentially. Restore the two known roles
// even if a write response is lost or the caller cancels after a commit.
func checkRoleBoundaries(ctx context.Context, admin *iam.Client, issuer *sts.Client,
	sessionClient func(aws.Credentials) *sts.Client, original []types.Role, name, account, trust string) (passed bool) {
	if len(original) != 2 || sessionClient == nil {
		return false
	}
	initial, err := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
	if err != nil || !rolePageFields(initial, original) {
		return false
	}
	_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	var issued *sts.Client
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := admin.DeleteRole(clean, &iam.DeleteRoleInput{RoleName: aws.String(name)})
		if err != nil && !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		_, err = admin.GetRole(clean, &iam.GetRoleInput{RoleName: aws.String(name)})
		if !errorCode(err, "NoSuchEntity") {
			passed = false
		}
		restored, err := admin.ListRoles(clean, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(restored, original) {
			passed = false
		}
		if issued != nil {
			_, err := issued.GetCallerIdentity(clean, &sts.GetCallerIdentityInput{})
			if !errorCode(err, "UnrecognizedClientException") {
				passed = false
			}
		}
	}()
	// Omit all three optional fields, including Path and Description.
	defaults, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(trust)})
	if err != nil || defaults == nil || !roleFields(defaults.Role, name, "/", account, trust, 3600, nil) {
		return false
	}
	for _, known := range original {
		if aws.ToString(known.RoleId) == aws.ToString(defaults.Role.RoleId) {
			return false
		}
	}
	got, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if err != nil || got == nil || !sameRoleFields(got.Role, defaults.Role) {
		return false
	}
	_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(name)})
	if err != nil {
		return false
	}
	_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	// Each rejection must leave the proposed role absent and the entire known
	// role inventory unchanged. Client-side validation errors cannot pass.
	for _, input := range []*iam.CreateRoleInput{
		{MaxSessionDuration: aws.Int32(3599)},
		{MaxSessionDuration: aws.Int32(43201)},
		{Description: aws.String(strings.Repeat("é", 1001))},
		{Description: aws.String("☃")},
		{Path: aws.String("")},
		{Path: aws.String("/unterminated")},
	} {
		input.RoleName, input.AssumeRolePolicyDocument = aws.String(name), aws.String(trust)
		_, err := admin.CreateRole(ctx, input)
		if !errorCode(err, "ValidationError") {
			return false
		}
		_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
		unchanged, err := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		if err != nil || !rolePageFields(unchanged, original) {
			return false
		}
	}
	description := strings.Repeat("é", 1000)
	maximum, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(trust), Description: aws.String(description), MaxSessionDuration: aws.Int32(43200)})
	if err != nil || maximum == nil || !roleFields(maximum.Role, name, "/", account, trust, 43200, &description) ||
		aws.ToString(maximum.Role.RoleId) == aws.ToString(defaults.Role.RoleId) {
		return false
	}
	for _, known := range original {
		if aws.ToString(known.RoleId) == aws.ToString(maximum.Role.RoleId) {
			return false
		}
	}
	got, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if err != nil || got == nil || !sameRoleFields(got.Role, maximum.Role) {
		return false
	}
	const session = "boundary-session"
	_, err = issuer.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: maximum.Role.Arn, RoleSessionName: aws.String(session), DurationSeconds: aws.Int32(43201)})
	if !errorCode(err, "ValidationError") || !rolePreserved(ctx, admin, maximum.Role, trust) {
		return false
	}
	started := time.Now()
	result, err := issuer.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: maximum.Role.Arn, RoleSessionName: aws.String(session), DurationSeconds: aws.Int32(43200)})
	finished := time.Now()
	if err != nil || !sessionFields(result, account, name, aws.ToString(maximum.Role.RoleId), session, 43200, started, finished) {
		return false
	}
	issued = sessionClient(aws.Credentials{AccessKeyID: aws.ToString(result.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(result.Credentials.SecretAccessKey), SessionToken: aws.ToString(result.Credentials.SessionToken)})
	identity, err := issued.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	return err == nil && callerIdentityFields(identity, account, aws.ToString(maximum.Role.RoleId)+":"+session,
		"arn:aws:sts::"+account+":assumed-role/"+name+"/"+session)
}
