// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// The pinned model uses roleNameType (1..64) on every scoped RoleName input.
// Admitted absent targets reach authorization/lookup; malformed names reject
// before either under bootstrap and the existing exact-resource role session.
func checkRoleNameBounds(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) bool {
	if len(roles) != 2 || len(original) != 2 || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	minimum, maximum := "_", strings.Repeat("z", 54)+"_+=,.@-A09"
	for _, role := range roles {
		if strings.EqualFold(aws.ToString(role.RoleName), minimum) || strings.EqualFold(aws.ToString(role.RoleName), maximum) {
			return false
		}
	}
	trust, err := url.QueryUnescape(aws.ToString(roles[1].AssumeRolePolicyDocument))
	if err != nil || trust == "" {
		return false
	}
	var requests []roleRejection
	for _, action := range []string{"GetRole", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "GetRolePolicy", "ListRolePolicies", "DeleteRolePolicy"} {
		for _, target := range []string{minimum, maximum, strings.Repeat("z", 65), "", "bad name", "!", "é"} {
			for caller, signer := range []aws.Credentials{bootstrap, issued} {
				params := url.Values{"Action": {action}, "Version": {"2010-05-08"}, "RoleName": {target}}
				if action == "PutRolePolicy" || action == "GetRolePolicy" || action == "DeleteRolePolicy" {
					params.Set("PolicyName", original[0].name)
				}
				if action == "PutRolePolicy" {
					params.Set("PolicyDocument", original[0].text)
				} else if action == "UpdateAssumeRolePolicy" {
					params.Set("PolicyDocument", trust)
				}
				code, status := "ValidationError", http.StatusBadRequest
				if target == minimum || target == maximum {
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
