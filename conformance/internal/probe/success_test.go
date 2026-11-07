// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"regexp"
	"strings"
	"testing"
)

var successActions = []string{"CreateUser", "GetUser", "ListUsers", "DeleteUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "GetUserPolicy", "ListUserPolicies", "DeleteUserPolicy", "CreateRole", "GetRole", "ListRoles", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "GetRolePolicy", "ListRolePolicies", "DeleteRolePolicy", "GetCallerIdentity", "AssumeRole"}

// Independent synthetic wire fixtures; no product serializer or validator
// shape generator creates expected XML. These values are never credentials.
func successFixture(action string) (string, string) {
	const user = `<Path>/</Path><UserName>synthetic</UserName><UserId>synthetic-user</UserId><Arn>arn:aws:iam::123456789012:user/synthetic</Arn><CreateDate>2026-10-04T00:00:00Z</CreateDate>`
	const role = `<Path>/</Path><RoleName>synthetic</RoleName><RoleId>synthetic-role</RoleId><Arn>arn:aws:iam::123456789012:role/synthetic</Arn><CreateDate>2026-10-04T00:00:00Z</CreateDate><AssumeRolePolicyDocument>%7B%7D</AssumeRolePolicyDocument><MaxSessionDuration>3600</MaxSessionDuration>`
	const key = `<UserName>synthetic</UserName><AccessKeyId>synthetic-key</AccessKeyId><Status>Active</Status><CreateDate>2026-10-04T00:00:00Z</CreateDate>`
	service, result := "iam", ""
	switch action {
	case "CreateUser", "GetUser":
		result = "<User>" + user + "</User>"
	case "CreateRole", "GetRole":
		result = "<Role>" + role + "</Role>"
	case "ListUsers":
		result = "<Users><member>" + user + "</member></Users><IsTruncated>false</IsTruncated>"
	case "ListRoles":
		result = "<Roles><member>" + role + "</member></Roles><IsTruncated>false</IsTruncated>"
	case "CreateAccessKey":
		result = "<AccessKey>" + key + "<SecretAccessKey>synthetic-secret</SecretAccessKey></AccessKey>"
	case "ListAccessKeys":
		result = "<AccessKeyMetadata><member>" + key + "</member></AccessKeyMetadata><IsTruncated>false</IsTruncated>"
	case "GetUserPolicy":
		result = "<UserName>synthetic</UserName><PolicyName>read</PolicyName><PolicyDocument>%7B%7D</PolicyDocument>"
	case "GetRolePolicy":
		result = "<RoleName>synthetic</RoleName><PolicyName>read</PolicyName><PolicyDocument>%7B%7D</PolicyDocument>"
	case "ListUserPolicies", "ListRolePolicies":
		result = "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>"
	case "GetCallerIdentity":
		service = "sts"
		result = "<UserId>synthetic-user</UserId><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/synthetic</Arn>"
	case "AssumeRole":
		service = "sts"
		result = "<Credentials><AccessKeyId>synthetic-key</AccessKeyId><SecretAccessKey>synthetic-secret</SecretAccessKey><SessionToken>synthetic-token</SessionToken><Expiration>2026-10-04T01:00:00Z</Expiration></Credentials><AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/synthetic/session</Arn><AssumedRoleId>synthetic-role:session</AssumedRoleId></AssumedRoleUser><PackedPolicySize>0</PackedPolicySize>"
	}
	if result != "" {
		result = "<" + action + "Result>" + result + "</" + action + "Result>"
	}
	return service, `<` + action + `Response xmlns="` + queryNamespace(service) + `">` + result + `<ResponseMetadata><RequestId>` + strings.Repeat("a", 32) + `</RequestId></ResponseMetadata></` + action + `Response>`
}

func TestQuerySuccessOperationShapes(t *testing.T) {
	id := strings.Repeat("a", 32)
	if len(successActions) != 23 {
		t.Fatal("M1-QUERY-001: incomplete operation fixtures")
	}
	for _, action := range successActions {
		t.Run(action, func(t *testing.T) {
			service, body := successFixture(action)
			if !querySuccessEnvelope([]byte(body), service, 200, action, id) ||
				!querySuccessEnvelope([]byte(`<?xml version="1.0" encoding="UTF-8"?>`+body), service, 200, action, id) {
				t.Fatal("M1-QUERY-001: valid operation shape rejected")
			}
			prefixed := regexp.MustCompile(`<(\/?)(([A-Za-z]+))`).ReplaceAllString(body, `<${1}q:${2}`)
			prefixed = strings.Replace(prefixed, `xmlns=`, `xmlns:q=`, 1)
			if !querySuccessEnvelope([]byte(" \n<!--synthetic-->"+prefixed+"\t"), service, 200, action, id) {
				t.Fatal("M1-QUERY-001: legal prefix/comment/whitespace rejected")
			}
			leaves := regexp.MustCompile(`<([A-Za-z]+)>[^<>]*</([A-Za-z]+)>`).FindAllStringSubmatch(body, -1)
			for _, leaf := range leaves {
				if leaf[1] != leaf[2] || leaf[1] == "member" {
					continue
				}
				missing := strings.Replace(body, leaf[0], "", 1)
				duplicate := strings.Replace(body, leaf[0], leaf[0]+leaf[0], 1)
				if querySuccessEnvelope([]byte(missing), service, 200, action, id) || querySuccessEnvelope([]byte(duplicate), service, 200, action, id) {
					t.Fatal("M1-QUERY-001: missing/duplicate required scalar accepted")
				}
			}
			for _, mutation := range []string{
				strings.Replace(body, "<RequestId>"+id+"</RequestId>", "", 1),
				strings.Replace(body, "</ResponseMetadata>", "<RequestId>"+id+"</RequestId></ResponseMetadata>", 1),
				strings.Replace(body, "</ResponseMetadata>", "<Unknown>extra</Unknown></ResponseMetadata>", 1),
				strings.Replace(body, "Response xmlns=", "Response unexpected=\"x\" xmlns=", 1),
				strings.Replace(body, queryNamespace(service), "https://wrong.invalid/", 1),
				body + body, body + "trailing", "<!DOCTYPE extra>" + body, "<?other value?>" + body,
				"\n<?xml version=\"1.0\"?>" + body, "<?xml?>" + body, "\u00a0" + body, body + "\u00a0",
			} {
				if querySuccessEnvelope([]byte(mutation), service, 200, action, id) {
					t.Fatal("M1-QUERY-001: corrupt framing/metadata accepted")
				}
			}
			if querySuccessEnvelope([]byte(body), service, 201, action, id) || querySuccessEnvelope([]byte(body), "unknown", 200, action, id) ||
				querySuccessEnvelope([]byte(body), service, 200, "Unknown", id) || querySuccessEnvelope([]byte(body), service, 200, action, strings.Repeat("b", 32)) {
				t.Fatal("M1-QUERY-001: invalid expectation binding accepted")
			}
		})
	}
}

func TestQuerySuccessFieldCorruption(t *testing.T) {
	id := strings.Repeat("a", 32)
	_, user := successFixture("GetUser")
	_, role := successFixture("GetRole")
	_, session := successFixture("AssumeRole")
	_, list := successFixture("ListUsers")
	_, empty := successFixture("DeleteUser")
	for _, tc := range []struct{ name, action, service, data string }{
		{"duplicate-leaf", "GetUser", "iam", strings.Replace(user, "</User>", "<UserId>other</UserId></User>", 1)},
		{"unknown-field", "GetUser", "iam", strings.Replace(user, "</User>", "<Tags></Tags></User>", 1)},
		{"missing-field", "GetUser", "iam", strings.Replace(user, "<Path>/</Path>", "", 1)},
		{"empty-field", "GetUser", "iam", strings.Replace(user, "<Path>/</Path>", "<Path></Path>", 1)},
		{"nested-leaf", "GetUser", "iam", strings.Replace(user, "<Path>/</Path>", "<Path><nested>/</nested></Path>", 1)},
		{"mixed-container-text", "GetUser", "iam", strings.Replace(user, "<User>", "<User>unexpected", 1)},
		{"foreign-child-namespace", "GetUser", "iam", strings.Replace(user, "<Path>", "<Path xmlns=\"other\">", 1)},
		{"leaf-attribute", "GetUser", "iam", strings.Replace(user, "<Path>", "<Path extra=\"x\">", 1)},
		{"non-utc-date", "GetUser", "iam", strings.Replace(user, "2026-10-04T00:00:00Z", "2026-10-04T01:00:00+01:00", 1)},
		{"invalid-date", "GetUser", "iam", strings.Replace(user, "2026-10-04T00:00:00Z", "invalid", 1)},
		{"role-duration", "GetRole", "iam", strings.Replace(role, "<MaxSessionDuration>3600", "<MaxSessionDuration>1", 1)},
		{"role-extension", "GetRole", "iam", strings.Replace(role, "</Role>", "<RoleLastUsed></RoleLastUsed></Role>", 1)},
		{"missing-secret", "AssumeRole", "sts", strings.Replace(session, "<SecretAccessKey>synthetic-secret</SecretAccessKey>", "", 1)},
		{"expiry-format", "AssumeRole", "sts", strings.Replace(session, "2026-10-04T01:00:00Z", "2026-10-04T01:00:00+00:00", 1)},
		{"unsupported-sts-field", "AssumeRole", "sts", strings.Replace(session, "</AssumeRoleResult>", "<SessionTokenSize>10</SessionTokenSize></AssumeRoleResult>", 1)},
		{"nonzero-packed-policy", "AssumeRole", "sts", strings.Replace(session, "<PackedPolicySize>0", "<PackedPolicySize>1", 1)},
		{"missing-next-marker", "ListUsers", "iam", strings.Replace(list, "<IsTruncated>false", "<IsTruncated>true", 1)},
		{"unexpected-final-marker", "ListUsers", "iam", strings.Replace(list, "</ListUsersResult>", "<Marker>extra</Marker></ListUsersResult>", 1)},
		{"invalid-bool", "ListUsers", "iam", strings.Replace(list, "<IsTruncated>false", "<IsTruncated>FALSE", 1)},
		{"empty-result-extension", "DeleteUser", "iam", strings.Replace(empty, "<ResponseMetadata>", "<DeleteUserResult></DeleteUserResult><ResponseMetadata>", 1)},
		{"oversized-body", "GetUser", "iam", strings.Repeat(" ", successBodyLimit) + user},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if querySuccessEnvelope([]byte(tc.data), tc.service, 200, tc.action, id) {
				t.Fatal("M1-QUERY-001: corrupted modeled field accepted")
			}
		})
	}
	for _, body := range []string{role, strings.Replace(role, "</Role>", "<Description></Description></Role>", 1), strings.Replace(role, "</Role>", "<Description>A &amp; B</Description></Role>", 1)} {
		if !querySuccessEnvelope([]byte(body), "iam", 200, "GetRole", id) {
			t.Fatal("M1-QUERY-001: optional description rejected")
		}
	}
	for _, body := range []string{
		strings.Replace(list, list[strings.Index(list, "<member>"):strings.Index(list, "</member>")+9], "", 1),
		strings.Replace(list, "<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated><Marker>synthetic</Marker>", 1),
	} {
		if !querySuccessEnvelope([]byte(body), "iam", 200, "ListUsers", id) {
			t.Fatal("M1-QUERY-001: empty/continued list rejected")
		}
	}
}

func FuzzQuerySuccessEnvelope(f *testing.F) {
	for _, action := range successActions {
		_, body := successFixture(action)
		f.Add(action, body)
	}
	f.Add("GetUser", "<")
	f.Fuzz(func(t *testing.T, action, data string) {
		service := "iam"
		if action == "GetCallerIdentity" || action == "AssumeRole" {
			service = "sts"
		}
		id := strings.Repeat("a", 32)
		if !querySuccessEnvelope([]byte(data), service, 200, action, id) {
			return
		}
		otherService := "sts"
		if service == "sts" {
			otherService = "iam"
		}
		if querySuccessEnvelope([]byte(data), otherService, 200, action, id) || querySuccessEnvelope([]byte(data), service, 201, action, id) ||
			querySuccessEnvelope([]byte(data), service, 200, "Unknown", id) || querySuccessEnvelope([]byte(data), service, 200, action, strings.Repeat("b", 32)) {
			t.Fatal("M1-QUERY-001: success envelope lost expectation binding")
		}
	})
}

func TestQuerySuccessCollectionBounds(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, action := range []string{"ListUsers", "ListRoles", "ListAccessKeys", "ListUserPolicies", "ListRolePolicies"} {
		_, body := successFixture(action)
		empty := body
		for strings.Contains(empty, "<member>") {
			start := strings.Index(empty, "<member>")
			end := strings.Index(empty, "</member>") + len("</member>")
			empty = empty[:start] + empty[end:]
		}
		if !querySuccessEnvelope([]byte(empty), "iam", 200, action, id) {
			t.Fatal("IAM-PAGE-001: empty collection rejected")
		}
	}
	_, body := successFixture("ListUserPolicies")
	start := strings.Index(body, "<PolicyNames>") + len("<PolicyNames>")
	end := strings.Index(body, "</PolicyNames>")
	thousand := body[:start] + strings.Repeat("<member>read</member>", 1000) + body[end:]
	excess := body[:start] + strings.Repeat("<member>read</member>", 1001) + body[end:]
	if !querySuccessEnvelope([]byte(thousand), "iam", 200, "ListUserPolicies", id) || querySuccessEnvelope([]byte(excess), "iam", 200, "ListUserPolicies", id) {
		t.Fatal("IAM-PAGE-001: harness collection bound failed")
	}
}
