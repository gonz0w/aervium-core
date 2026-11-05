// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

const trustDocumentRole = "_trust-document"

func checkCreateRoleTrustDocuments(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) bool {
	if client == nil || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	return checkCreateRoleTrustLifecycle(ctx, admin, session, bundle.Account, roles, original, trust) &&
		checkCreateRoleTrustRejections(ctx, admin, session, client, bootstrap, issued, bundle, roles, original, trust) &&
		checkCreateTrustQuota(ctx, admin, session, client, bootstrap, issued, bundle, roles, original, trust)
}

func trustCreationSetup(roles []types.Role, original []knownPolicy, trust string) bool {
	if len(roles) != 2 || len(original) != 2 || original[0].name >= original[1].name {
		return false
	}
	for _, role := range roles {
		if strings.EqualFold(aws.ToString(role.RoleName), trustDocumentRole) {
			return false
		}
	}
	decoded, err := url.QueryUnescape(aws.ToString(roles[1].AssumeRolePolicyDocument))
	return err == nil && decoded == trust
}

// Cleanup never adopts a returned name or repairs original/unknown roles.
// All three stages run even when deletion or absence fails.
func createdTrustRoleRestored(ctx context.Context, admin, session *iam.Client, roles []types.Role, original []knownPolicy) bool {
	_, removed := admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(trustDocumentRole)})
	_, absent := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
	preserved := roleInputsPreserved(ctx, admin, session, roles, original)
	return (removed == nil || errorCode(removed, "NoSuchEntity")) && errorCode(absent, "NoSuchEntity") && preserved
}

func checkCreateRoleTrustLifecycle(ctx context.Context, admin, session *iam.Client, account string,
	roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || session == nil || !trustCreationSetup(roles, original, trust) {
		return false
	}
	documents, _, ok := policyDocuments(trust)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	_, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !createdTrustRoleRestored(clean, admin, session, roles, original) {
			passed = false
		}
	}()
	ids := []string{aws.ToString(roles[0].RoleId), aws.ToString(roles[1].RoleId)}
	for _, text := range documents {
		created, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(trustDocumentRole), AssumeRolePolicyDocument: aws.String(text)})
		if err != nil || created == nil || !roleFields(created.Role, trustDocumentRole, "/", account, text, 3600, nil) || slices.Contains(ids, aws.ToString(created.Role.RoleId)) {
			return false
		}
		ids = append(ids, aws.ToString(created.Role.RoleId))
		got, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
		if err != nil || got == nil || !sameRoleFields(got.Role, created.Role) {
			return false
		}
		empty, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(trustDocumentRole), MaxItems: aws.Int32(1000)})
		if err != nil || !rolePolicyListFields(empty, nil, false) {
			return false
		}
		inventory := append(slices.Clone(roles), *created.Role)
		slices.SortFunc(inventory, func(a, b types.Role) int { return cmp.Compare(aws.ToString(a.RoleName), aws.ToString(b.RoleName)) })
		if !roleInputsInventoryPreserved(ctx, admin, session, roles, original, inventory) {
			return false
		}
		_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(trustDocumentRole)})
		if err != nil {
			return false
		}
		_, err = admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
		if !errorCode(err, "NoSuchEntity") || !roleInputsPreserved(ctx, admin, session, roles, original) {
			return false
		}
	}
	return true
}

// Seven malformed creation documents under bootstrap and the existing session.
// Own the proven-absent fixed name before requests, including rejected/lost writes.
func checkCreateRoleTrustRejections(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || session == nil || client == nil || issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" || !trustCreationSetup(roles, original, trust) {
		return false
	}
	_, documents, ok := policyDocuments(trust)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	_, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
	if !errorCode(err, "NoSuchEntity") {
		return false
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !createdTrustRoleRestored(clean, admin, session, roles, original) {
			passed = false
		}
	}()
	for _, text := range documents {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "MalformedPolicyDocument", http.StatusBadRequest
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"CreateRole"}, "Version": {"2010-05-08"}, "RoleName": {trustDocumentRole}, "AssumeRolePolicyDocument": {text}}
			data, actual, id, ok := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !ok || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) {
				return false
			}
			_, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
			if !errorCode(err, "NoSuchEntity") || !roleInputsPreserved(ctx, admin, session, roles, original) {
				return false
			}
		}
	}
	return true
}

const createTrustQuotaLimit = 2048

// Add only inert metadata to independently supplied trust. Count admitted raw
// characters, excluding the four supported whitespace characters, not bytes.
func createTrustQuotaDocuments(trust string) (near, at, over string, ok bool) {
	var root map[string]json.RawMessage
	if !utf8.ValidString(trust) || !strings.HasPrefix(trust, "{") ||
		json.Unmarshal([]byte(trust), &root) != nil || root == nil {
		return "", "", "", false
	}
	if _, exists := root["Id"]; exists {
		return "", "", "", false
	}
	size := 0
	for _, r := range trust {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		if r < 0x20 || r > 0xff {
			return "", "", "", false
		}
		size++
	}
	padding := createTrustQuotaLimit - size - 8
	if padding < 1 || utf8.RuneCountInString(trust)+8+padding+1+7 > policyDocumentMax {
		return "", "", "", false
	}
	withID := func(n int) string { return `{"Id":"` + strings.Repeat("é", n) + `",` + trust[1:] }
	return withID(padding - 1), withID(padding), withID(padding + 1), true
}

func checkCreateTrustQuota(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || session == nil || client == nil || !trustCreationSetup(roles, original, trust) ||
		original[0].name == "" || aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) || bundle.Account == "" ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || issued.AccessKeyID == "" || issued.SecretAccessKey == "" ||
		issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	near, at, over, ok := createTrustQuotaDocuments(trust)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	absent := func() bool {
		_, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
		return errorCode(err, "NoSuchEntity")
	}
	if !absent() {
		return false
	}
	// Own only the fixed name proven absent, before any attempted creation.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !createdTrustRoleRestored(clean, admin, session, roles, original) {
			passed = false
		}
	}()
	present := func(created *types.Role) bool {
		got, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
		if err != nil || got == nil || !sameRoleFields(got.Role, created) {
			return false
		}
		empty, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(trustDocumentRole), MaxItems: aws.Int32(1000)})
		if err != nil || !rolePolicyListFields(empty, nil, false) {
			return false
		}
		inventory := append(slices.Clone(roles), *created)
		slices.SortFunc(inventory, func(a, b types.Role) int { return cmp.Compare(aws.ToString(a.RoleName), aws.ToString(b.RoleName)) })
		return roleInputsInventoryPreserved(ctx, admin, session, roles, original, inventory)
	}
	rejected := func(created *types.Role) bool {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "LimitExceeded", http.StatusConflict
			if created != nil {
				code = "EntityAlreadyExists"
			}
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"CreateRole"}, "Version": {"2010-05-08"}, "RoleName": {trustDocumentRole}, "AssumeRolePolicyDocument": {over}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) {
				return false
			}
			if created == nil {
				if !absent() || !roleInputsPreserved(ctx, admin, session, roles, original) {
					return false
				}
			} else if !present(created) {
				return false
			}
		}
		return true
	}
	if !rejected(nil) {
		return false
	}
	ids := []string{aws.ToString(roles[0].RoleId), aws.ToString(roles[1].RoleId)}
	for index, text := range []string{near, at, "\t\r\n " + at + "\n\t "} {
		created, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(trustDocumentRole), AssumeRolePolicyDocument: aws.String(text)})
		if err != nil || created == nil || !roleFields(created.Role, trustDocumentRole, "/", bundle.Account, text, 3600, nil) || slices.Contains(ids, aws.ToString(created.Role.RoleId)) {
			return false
		}
		ids = append(ids, aws.ToString(created.Role.RoleId))
		if !present(created.Role) || index == 1 && !rejected(created.Role) {
			return false
		}
		_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(trustDocumentRole)})
		if err != nil || !absent() || !roleInputsPreserved(ctx, admin, session, roles, original) {
			return false
		}
	}
	return true
}

// Reuse known-principal grammar fixtures, with creation-specific ownership and lifecycles.
func checkCreateTrustGrammar(ctx context.Context, admin, session *iam.Client, client *http.Client,
	bootstrap, issued aws.Credentials, bundle Bundle, roles []types.Role, original []knownPolicy, trust string) (passed bool) {
	if admin == nil || session == nil || client == nil || !trustCreationSetup(roles, original, trust) ||
		original[0].name == "" || original[1].name == "" || aws.ToString(roles[0].RoleName) == "" || aws.ToString(roles[1].RoleName) == "" ||
		strings.EqualFold(aws.ToString(roles[0].RoleName), aws.ToString(roles[1].RoleName)) || bundle.Account == "" ||
		bootstrap.AccessKeyID == "" || bootstrap.SecretAccessKey == "" || issued.AccessKeyID == "" || issued.SecretAccessKey == "" ||
		issued.AccessKeyID == bootstrap.AccessKeyID || issued.SessionToken == "" {
		return false
	}
	valid, invalid, ok := trustGrammarDocuments(bundle.Account, aws.ToString(roles[1].Arn), aws.ToString(roles[1].RoleName), trust)
	if !ok || !roleInputsPreserved(ctx, admin, session, roles, original) {
		return false
	}
	absent := func() bool {
		_, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
		return errorCode(err, "NoSuchEntity")
	}
	if !absent() {
		return false
	}
	// Own only the fixed name proven absent, before any attempted creation.
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if !createdTrustRoleRestored(clean, admin, session, roles, original) {
			passed = false
		}
	}()
	for _, text := range invalid {
		for caller, signer := range []aws.Credentials{bootstrap, issued} {
			code, status := "MalformedPolicyDocument", http.StatusBadRequest
			if caller == 1 {
				code, status = "AccessDenied", http.StatusForbidden
			}
			params := url.Values{"Action": {"CreateRole"}, "Version": {"2010-05-08"}, "RoleName": {trustDocumentRole}, "AssumeRolePolicyDocument": {text}}
			data, actual, id, signed := signedIAM(ctx, client, signer, bundle.IAMEndpoint, bundle.Region, "POST", params)
			if !signed || actual != status || !queryErrorEnvelope(data, "iam", actual, code, id) ||
				!absent() || !roleInputsPreserved(ctx, admin, session, roles, original) {
				return false
			}
		}
	}
	ids := []string{aws.ToString(roles[0].RoleId), aws.ToString(roles[1].RoleId)}
	for _, text := range valid {
		created, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(trustDocumentRole), AssumeRolePolicyDocument: aws.String(text)})
		if err != nil || created == nil || !roleFields(created.Role, trustDocumentRole, "/", bundle.Account, text, 3600, nil) || slices.Contains(ids, aws.ToString(created.Role.RoleId)) {
			return false
		}
		ids = append(ids, aws.ToString(created.Role.RoleId))
		got, err := admin.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(trustDocumentRole)})
		if err != nil || got == nil || !sameRoleFields(got.Role, created.Role) {
			return false
		}
		empty, err := admin.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(trustDocumentRole), MaxItems: aws.Int32(1000)})
		if err != nil || !rolePolicyListFields(empty, nil, false) {
			return false
		}
		inventory := append(slices.Clone(roles), *created.Role)
		slices.SortFunc(inventory, func(a, b types.Role) int { return cmp.Compare(aws.ToString(a.RoleName), aws.ToString(b.RoleName)) })
		if !roleInputsInventoryPreserved(ctx, admin, session, roles, original, inventory) {
			return false
		}
		_, err = admin.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(trustDocumentRole)})
		if err != nil || !absent() || !roleInputsPreserved(ctx, admin, session, roles, original) {
			return false
		}
	}
	return true
}
