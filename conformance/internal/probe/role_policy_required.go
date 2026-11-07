// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// Reject one missing/empty field at a time without changing known policies or
// the existing session's public authorization. No new resource is owned here.
func checkRequiredRolePolicyInputs(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy) (passed bool) {
	if len(roles) != 2 || len(original) != 2 {
		return false
	}
	role := aws.ToString(roles[1].RoleName)
	var requests []roleRejection
	for _, operation := range []struct {
		action   string
		valid    url.Values
		required []string
	}{
		{"PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {original[0].name}, "PolicyDocument": {original[0].text}}, []string{"RoleName", "PolicyName", "PolicyDocument"}},
		{"GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {original[0].name}}, []string{"RoleName", "PolicyName"}},
		{"ListRolePolicies", url.Values{"RoleName": {role}}, []string{"RoleName"}},
		{"DeleteRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {original[0].name}}, []string{"RoleName", "PolicyName"}},
	} {
		for _, field := range operation.required {
			for _, empty := range []bool{false, true} {
				parameters := url.Values{"Action": {operation.action}, "Version": {"2010-05-08"}}
				for key, values := range operation.valid {
					parameters[key] = append([]string(nil), values...)
				}
				if empty {
					parameters.Set(field, "")
				} else {
					parameters.Del(field)
				}
				requests = append(requests, roleRejection{bootstrap, parameters, "ValidationError", http.StatusBadRequest})
			}
		}
	}
	return checkRoleRejections(ctx, admin, session, client, bundle, roles, original, requests)
}

type roleRejection struct {
	credentials aws.Credentials
	parameters  url.Values
	code        string
	status      int
}

// Rejection batches share the same six complete public preservation reads, without
// allocating or repairing resources. Required-field requests retain their order.
func checkRoleRejections(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bundle Bundle, roles []types.Role, original []knownPolicy, requests []roleRejection) (passed bool) {
	if len(roles) != 2 || len(original) != 2 || original[0].name >= original[1].name || client == nil || session == nil {
		return false
	}
	preserved := func(read context.Context) bool {
		return roleInputsPreserved(read, admin, session, roles, original)
	}
	if !preserved(ctx) {
		return false
	}
	// Final verification uses an independent deadline after cancellation or a
	// lost response. Never delete/replace an original or unknown policy to repair
	// a failed assertion; the outer workflow owns resource/process teardown.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !preserved(clean) {
			passed = false
		}
	}()
	for _, request := range requests {
		data, status, id, ok := signedIAM(ctx, client, request.credentials, bundle.IAMEndpoint, bundle.Region, "POST", request.parameters)
		if !ok || status != request.status || !queryErrorEnvelope(data, "iam", status, request.code, id) || !preserved(ctx) {
			return false
		}
	}
	return true
}

// A known temporary policy adds one GetRolePolicy read to the six-read baseline.
// Expected names/documents are supplied independently and checked in full.
func roleInputsPreserved(ctx context.Context, admin, session *iam.Client, roles []types.Role, original []knownPolicy) bool {
	return roleInputsInventoryPreserved(ctx, admin, session, roles, original, roles)
}

// The trust-creation lifecycle supplies one independently checked extra role;
// the original policy and session reads retain their six-request inventory.
func roleInputsInventoryPreserved(ctx context.Context, admin, session *iam.Client, roles []types.Role, original []knownPolicy, inventory []types.Role) bool {
	if len(roles) != 2 || len(original) < 2 || len(inventory) < 2 || len(inventory) > 3 || admin == nil || session == nil {
		return false
	}
	role, other := aws.ToString(roles[1].RoleName), aws.ToString(roles[0].RoleName)
	all, err := admin.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
	if err != nil || !rolePageFields(all, inventory) || !rolePoliciesPreserved(ctx, admin, role, original) {
		return false
	}
	empty, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(other), MaxItems: aws.Int32(1000)})
	if err != nil || !rolePolicyListFields(empty, nil, false) {
		return false
	}
	got, err := session.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(role)})
	return err == nil && got != nil && sameRoleFields(got.Role, &roles[1])
}
