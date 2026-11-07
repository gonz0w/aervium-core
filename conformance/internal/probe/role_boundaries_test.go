// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func TestRoleBoundarySDKSequenceAndCleanup(t *testing.T) {
	const account, name, id = "123456789012", "fixture-bounds", "0123456789abcdef0123456789abcdef"
	const issuedKey, issuedSecret, issuedToken = "SSSSSSSSSSSSSSSSSSSS", "ssssssssssssssssssssssssssssssssssssssss", "tttttttttttttttttttttttttttttttttttttttt"
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	description := strings.Repeat("é", 1000)
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	role := func(name, roleID string, duration int32, description *string) types.Role {
		return types.Role{RoleName: aws.String(name), RoleId: aws.String(roleID), Path: aws.String("/"), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(duration), Description: description}
	}
	original := []types.Role{role("fixture-other", "id-other", 3600, aws.String("")), role("fixture-reader", "id-reader", 7200, aws.String("read"))}
	defaults, maximum := role(name, "id-default", 3600, nil), role(name, "id-maximum", 43200, &description)
	roleXML := func(v types.Role) string {
		body := "<RoleName>" + aws.ToString(v.RoleName) + "</RoleName><RoleId>" + aws.ToString(v.RoleId) + "</RoleId><Path>" + aws.ToString(v.Path) + "</Path><Arn>" + aws.ToString(v.Arn) + "</Arn><CreateDate>" + v.CreateDate.Format(time.RFC3339) + "</CreateDate><AssumeRolePolicyDocument>" + aws.ToString(v.AssumeRolePolicyDocument) + "</AssumeRolePolicyDocument><MaxSessionDuration>" + strconv.Itoa(int(aws.ToInt32(v.MaxSessionDuration))) + "</MaxSessionDuration>"
		if v.Description != nil {
			body += "<Description>" + *v.Description + "</Description>"
		}
		return body
	}
	response := func(service, action, body string) string {
		if body != "" {
			body = "<" + action + "Result>" + body + "</" + action + "Result>"
		}
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `">` + body + "<ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	inventory := "<Roles><member>" + roleXML(original[0]) + "</member><member>" + roleXML(original[1]) + "</member></Roles><IsTruncated>false</IsTruncated>"
	identity := "<Account>" + account + "</Account><UserId>id-maximum:boundary-session</UserId><Arn>arn:aws:sts::" + account + ":assumed-role/" + name + "/boundary-session</Arn>"
	missing := syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	type step struct {
		service, action, signer string
		params                  map[string]string
		status                  int
		body                    string
	}
	list := step{"iam", "ListRoles", "ADMIN", map[string]string{"MaxItems": "1000"}, 200, response("iam", "ListRoles", inventory)}
	absent := step{"iam", "GetRole", "ADMIN", map[string]string{"RoleName": name}, 404, missing}
	deleteRole := step{"iam", "DeleteRole", "ADMIN", map[string]string{"RoleName": name}, 200, response("iam", "DeleteRole", "")}
	get := func(v types.Role) step {
		return step{"iam", "GetRole", "ADMIN", map[string]string{"RoleName": name}, 200, response("iam", "GetRole", "<Role>"+roleXML(v)+"</Role>")}
	}
	create := func(params map[string]string, v types.Role) step {
		params["RoleName"], params["AssumeRolePolicyDocument"] = name, trust
		return step{"iam", "CreateRole", "ADMIN", params, 200, response("iam", "CreateRole", "<Role>"+roleXML(v)+"</Role>")}
	}
	plan := []step{list, absent, create(map[string]string{}, defaults), get(defaults), deleteRole, absent}
	for _, params := range []map[string]string{
		{"MaxSessionDuration": "3599"}, {"MaxSessionDuration": "43201"}, {"Description": strings.Repeat("é", 1001)},
		{"Description": "☃"}, {"Path": ""}, {"Path": "/unterminated"},
	} {
		rejected := create(params, defaults)
		rejected.status, rejected.body = 400, validation
		plan = append(plan, rejected, absent, list)
	}
	plan = append(plan,
		create(map[string]string{"Description": description, "MaxSessionDuration": "43200"}, maximum), get(maximum),
		step{"sts", "AssumeRole", "USER", map[string]string{"RoleArn": aws.ToString(maximum.Arn), "RoleSessionName": "boundary-session", "DurationSeconds": "43201"}, 400, syntheticError(queryNamespace("sts"), "Sender", "ValidationError", id)},
		get(maximum),
		step{"sts", "AssumeRole", "USER", map[string]string{"RoleArn": aws.ToString(maximum.Arn), "RoleSessionName": "boundary-session", "DurationSeconds": "43200"}, 200, "dynamic-session"},
		step{"sts", "GetCallerIdentity", issuedKey, map[string]string{}, 200, response("sts", "GetCallerIdentity", identity)},
		deleteRole, absent, list,
		step{"sts", "GetCallerIdentity", issuedKey, map[string]string{}, 403, syntheticError(queryNamespace("sts"), "Sender", "UnrecognizedClientException", id)},
	)
	type scenario struct {
		name                string
		at                  int
		status              int
		body                string
		transport, canceled bool
	}
	scenarios := []scenario{
		{name: "valid", at: -1},
		{name: "incomplete-baseline", at: 0, status: 200, body: response("iam", "ListRoles", strings.Replace(inventory, "<IsTruncated>false", "<IsTruncated>true", 1))},
		{name: "preexisting-name", at: 1, status: 200, body: get(defaults).body},
		{name: "default-path", at: 2, status: 200, body: strings.Replace(create(map[string]string{}, defaults).body, "<Path>/</Path>", "<Path>/wrong/</Path>", 1)},
		{name: "default-description-presence", at: 2, status: 200, body: strings.Replace(create(map[string]string{}, defaults).body, "</Role>", "<Description></Description></Role>", 1)},
		{name: "default-duration", at: 2, status: 200, body: strings.Replace(create(map[string]string{}, defaults).body, "<MaxSessionDuration>3600", "<MaxSessionDuration>7200", 1)},
		{name: "default-reused-known-id", at: 2, status: 200, body: strings.Replace(create(map[string]string{}, defaults).body, "id-default", "id-reader", 1)},
		{name: "default-read-changed", at: 3, status: 200, body: strings.Replace(get(defaults).body, "id-default", "other-id", 1)},
		{name: "default-delete-failed", at: 4, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)},
		{name: "default-not-absent", at: 5, status: 200, body: get(defaults).body},
		{name: "lower-duration-accepted", at: 6, status: 200, body: create(map[string]string{}, defaults).body},
		{name: "upper-duration-wrong-code", at: 9, status: 400, body: syntheticError(queryNamespace("iam"), "Sender", "MalformedPolicyDocument", id)},
		{name: "description-overflow-wrong-status", at: 12, status: 403, body: validation},
		{name: "description-pattern-accepted", at: 15, status: 200, body: create(map[string]string{}, defaults).body},
		{name: "empty-path-accepted", at: 18, status: 200, body: create(map[string]string{}, defaults).body},
		{name: "invalid-path-allocated", at: 22, status: 200, body: get(defaults).body},
		{name: "rejection-inventory-changed", at: 23, status: 200, body: response("iam", "ListRoles", strings.Replace(inventory, "id-reader", "changed-id", 1))},
		{name: "maximum-description-trimmed", at: 24, status: 200, body: strings.Replace(plan[24].body, description, strings.Repeat("é", 999), 1)},
		{name: "maximum-duration-trimmed", at: 24, status: 200, body: strings.Replace(plan[24].body, "<MaxSessionDuration>43200", "<MaxSessionDuration>3600", 1)},
		{name: "maximum-reused-deleted-id", at: 24, status: 200, body: strings.Replace(plan[24].body, "id-maximum", "id-default", 1)},
		{name: "maximum-reused-known-id", at: 24, status: 200, body: strings.Replace(plan[24].body, "id-maximum", "id-other", 1)},
		{name: "maximum-read-changed", at: 25, status: 200, body: strings.Replace(get(maximum).body, "id-maximum", "changed-id", 1)},
		{name: "session-upper-accepted", at: 26, status: 200, body: "dynamic-session"},
		{name: "session-rejection-role-changed", at: 27, status: 200, body: strings.Replace(get(maximum).body, description, "wrong", 1)},
		{name: "session-duration-short", at: 28, status: 200, body: "short-session"},
		{name: "session-expiration-non-utc", at: 28, status: 200, body: "nonutc-session"},
		{name: "issued-identity-foreign", at: 29, status: 200, body: response("sts", "GetCallerIdentity", strings.Replace(identity, account, "999999999999", 1))},
		{name: "cleanup-delete-failed", at: 30, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)},
		{name: "cleanup-still-readable", at: 31, status: 200, body: get(maximum).body},
		{name: "restoration-inventory-changed", at: 32, status: 200, body: response("iam", "ListRoles", strings.Replace(inventory, "id-reader", "changed-id", 1))},
		{name: "issued-session-not-revoked", at: 33, status: 200, body: response("sts", "GetCallerIdentity", identity)},
		{name: "cleanup-already-absent", at: 30, status: 404, body: missing},
		{name: "lost-default-create", at: 2, transport: true},
		{name: "canceled-default-read", at: 3, transport: true, canceled: true},
		{name: "lost-maximum-create", at: 24, transport: true},
		{name: "lost-session-response", at: 28, transport: true},
		{name: "canceled-issued-read", at: 29, transport: true, canceled: true},
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
			}
			if tc.at >= 0 && tc.at < 30 {
				steps = steps[:tc.at+1]
				if tc.at >= 2 {
					end := 33
					if tc.at == 29 {
						end = 34
					}
					steps = append(steps, plan[30:end]...)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("IAM-ROLE-001: unexpected or unbounded boundary request")
				}
				at := index
				expected := steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("IAM-ROLE-001: cleanup used canceled caller context")
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal("IAM-ROLE-001: unreadable synthetic request")
				}
				values, err := url.ParseQuery(string(data))
				version := "2010-05-08"
				if expected.service == "sts" {
					version = "2011-06-15"
				}
				if err != nil || values.Get("Action") != expected.action || values.Get("Version") != version || len(values) != len(expected.params)+2 {
					t.Fatalf("M1-QUERY-001: request %d action %s expected %s, fields %d expected %d", at, values.Get("Action"), expected.action, len(values), len(expected.params)+2)
				}
				for key, value := range expected.params {
					if len(values[key]) != 1 || values.Get(key) != value {
						t.Fatal("M1-QUERY-001: default omission, Unicode description or boundary value not forwarded exactly")
					}
				}
				if !strings.Contains(r.Header.Get("Authorization"), "Credential="+expected.signer+"/") {
					t.Fatal("STS-SESSION-001: wrong authenticated boundary client")
				}
				if expected.signer == issuedKey && r.Header.Get("X-Amz-Security-Token") != issuedToken {
					t.Fatal("STS-SESSION-001: issued token missing")
				}
				if tc.transport && at == tc.at {
					if tc.canceled {
						cancel()
						return nil, context.Canceled
					}
					return nil, context.DeadlineExceeded
				}
				body := expected.body
				if body == "dynamic-session" || body == "short-session" || body == "nonutc-session" {
					duration := 12 * time.Hour
					if body == "short-session" {
						duration = 11 * time.Hour
					}
					expirationTime := time.Now().UTC().Truncate(time.Second).Add(duration)
					if body == "nonutc-session" {
						expirationTime = expirationTime.In(time.FixedZone("synthetic", 3600))
					}
					expiration := expirationTime.Format(time.RFC3339)
					body = response("sts", "AssumeRole", "<Credentials><AccessKeyId>"+issuedKey+"</AccessKeyId><SecretAccessKey>"+issuedSecret+"</SecretAccessKey><SessionToken>"+issuedToken+"</SessionToken><Expiration>"+expiration+"</Expiration></Credentials><AssumedRoleUser><Arn>arn:aws:sts::"+account+":assumed-role/"+name+"/boundary-session</Arn><AssumedRoleId>id-maximum:boundary-session</AssumedRoleId></AssumedRoleUser><PackedPolicySize>0</PackedPolicySize>")
				}
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {id}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})}
			config := func(key, secret, token string) aws.Config {
				return aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: secret, SessionToken: token}, nil
				})}
			}
			admin := iam.NewFromConfig(config("ADMIN", "synthetic-only-secret", ""), func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			stsFor := func(c aws.Credentials) *sts.Client {
				return sts.NewFromConfig(config(c.AccessKeyID, c.SecretAccessKey, c.SessionToken), func(o *sts.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			}
			issuer := stsFor(aws.Credentials{AccessKeyID: "USER", SecretAccessKey: "synthetic-only-secret"})
			passed := checkRoleBoundaries(ctx, admin, issuer, stsFor, original, name, account, trust)
			if passed != (tc.name == "valid" || tc.name == "cleanup-already-absent") || index != len(steps) {
				t.Fatal("IAM-ROLE-001/STS-SESSION-001: wrong boundary acceptance, request bound or finalization")
			}
		})
	}
}
