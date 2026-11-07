// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func checkRolePolicyNameBounds(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) bool {
	if client == nil || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	return checkRolePolicyNameLifecycle(ctx, admin, session, roles, original) &&
		checkRolePolicyNameRejections(ctx, admin, session, client, bootstrap, issued, bundle, roles, original)
}

// Prove both names absent before ownership. Duplicate an existing allowance,
// require its exact submitted text and preserve every original/session field.
func checkRolePolicyNameLifecycle(ctx context.Context, admin, session *iam.Client,
	roles []types.Role, original []knownPolicy) (passed bool) {
	if len(roles) != 2 || len(original) != 2 || original[0].name >= original[1].name || admin == nil || session == nil {
		return false
	}
	role := aws.ToString(roles[1].RoleName)
	names := []string{"_", strings.Repeat("z", 118) + "_+=,.@-A09"}
	for _, known := range original {
		if slices.Contains(names, known.name) {
			return false
		}
	}
	if !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	for _, name := range names {
		_, err := admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(name)})
		if !errorCode(err, "NoSuchEntity") {
			return false
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, name := range names {
			_, err := admin.DeleteRolePolicy(clean, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(name)})
			if err != nil && !errorCode(err, "NoSuchEntity") {
				passed = false
			}
			_, err = admin.GetRolePolicy(clean, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(name)})
			if !errorCode(err, "NoSuchEntity") {
				passed = false
			}
		}
		if !roleInputsPreserved(clean, admin, session, roles, original) {
			passed = false
		}
	}()
	text := original[0].text + "\n"
	for _, name := range names {
		_, err := admin.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(name), PolicyDocument: aws.String(text)})
		if err != nil {
			return false
		}
		withTemporary := append(slices.Clone(original), knownPolicy{name, text})
		slices.SortFunc(withTemporary, func(a, b knownPolicy) int { return cmp.Compare(a.name, b.name) })
		if !roleInputsPreserved(ctx, admin, session, roles, withTemporary) {
			return false
		}
		_, err = admin.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(name)})
		if err != nil {
			return false
		}
		_, err = admin.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(name)})
		if !errorCode(err, "NoSuchEntity") || !roleInputsPreserved(ctx, admin, session, roles, original) {
			return false
		}
	}
	return true
}

// Forty signed controls: five malformed names on three operations/two callers;
// admitted absent Get/Delete targets and admitted Put targets under the session.
func checkRolePolicyNameRejections(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) bool {
	if len(roles) != 2 || len(original) != 2 || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	minimum, maximum := "_", strings.Repeat("z", 118)+"_+=,.@-A09"
	for _, known := range original {
		if known.name == minimum || known.name == maximum {
			return false
		}
	}
	var requests []roleRejection
	for _, action := range []string{"PutRolePolicy", "GetRolePolicy", "DeleteRolePolicy"} {
		for _, name := range []string{minimum, maximum, strings.Repeat("z", 129), "", "bad name", "!", "é"} {
			valid := name == minimum || name == maximum
			for caller, signer := range []aws.Credentials{bootstrap, issued} {
				if valid && action == "PutRolePolicy" && caller == 0 {
					continue // Successful administrator Put is covered by the lifecycle.
				}
				params := url.Values{"Action": {action}, "Version": {"2010-05-08"}, "RoleName": {aws.ToString(roles[1].RoleName)}, "PolicyName": {name}}
				if action == "PutRolePolicy" {
					params.Set("PolicyDocument", original[0].text)
				}
				code, status := "ValidationError", http.StatusBadRequest
				if valid {
					code, status = "NoSuchEntity", http.StatusNotFound
					if caller == 1 {
						code, status = "AccessDenied", http.StatusForbidden
					}
				}
				requests = append(requests, roleRejection{signer, params, code, status})
			}
		}
	}
	return checkRoleRejections(ctx, admin, session, client, bundle, roles, original, requests)
}
