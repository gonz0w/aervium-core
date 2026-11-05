// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func TestSessionKeyTargetsWireLifecycleAndCleanup(t *testing.T) {
	const account, name, role, other, id = "123456789012", "issuer", "reader", "other", "0123456789abcdef0123456789abcdef"
	const rootKey, userKey, sessionKey, newKey = "RRRRRRRRRRRRRRRRRRRR", "BBBBBBBBBBBBBBBBBBBB", "SSSSSSSSSSSSSSSSSSSS", "AAAAAAAAAAAAAAAAAAAA"
	const sessionID, sessionARN = "id-reader:session", "arn:aws:sts::123456789012:assumed-role/reader/session"
	const token = "synthetic-session-token"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	newDate := date.Add(time.Second)
	user := &types.User{UserName: aws.String(name), UserId: aws.String("id-issuer"), Arn: aws.String("arn:aws:iam::" + account + ":user/" + name), Path: aws.String("/"), CreateDate: &date}
	key := &types.AccessKey{UserName: user.UserName, AccessKeyId: aws.String(userKey), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date}
	trust := trustPolicy(*user.Arn)
	knownRole := func(name, roleID string) types.Role {
		return types.Role{RoleName: aws.String(name), RoleId: aws.String(roleID), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(7200)}
	}
	roles := []types.Role{knownRole(other, "id-other"), knownRole(role, "id-reader")}
	roleXML := func(v types.Role) string {
		return "<RoleName>" + *v.RoleName + "</RoleName><RoleId>" + *v.RoleId + "</RoleId><Arn>" + *v.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate><AssumeRolePolicyDocument>" + *v.AssumeRolePolicyDocument + "</AssumeRolePolicyDocument><MaxSessionDuration>7200</MaxSessionDuration>"
	}
	userXML := "<UserName>issuer</UserName><UserId>id-issuer</UserId><Arn>" + *user.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	policies := []knownPolicy{{"read", read}, {"second", read + "\n"}}
	// This request oracle is independent of the helper's grant/request tables.
	grant := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"arn:aws:iam::123456789012:user/issuer"}}`
	response := func(service, action, body string) string {
		result := ""
		if body != "" {
			result = "<" + action + "Result>" + body + "</" + action + "Result>"
		}
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `">` + result + "<ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	metadata := func(key, status string, created time.Time) string {
		return "<member><UserName>issuer</UserName><AccessKeyId>" + key + "</AccessKeyId><Status>" + status + "</Status><CreateDate>" + created.Format(time.RFC3339) + "</CreateDate></member>"
	}
	identity := func(signer, userID, arn string) step {
		return step{signer, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>"+userID+"</UserId><Arn>"+arn+"</Arn>")}
	}
	userIdentity, sessionIdentity := identity(userKey, "id-issuer", *user.Arn), identity(sessionKey, sessionID, sessionARN)
	state := func(granted bool, newStatus string) []step {
		names := "<member>read</member><member>second</member>"
		if granted {
			names = "<member>key-targets</member>" + names
		}
		steps := []step{
			{rootKey, "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
			{rootKey, "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("iam", "ListRolePolicies", "<PolicyNames>"+names+"</PolicyNames><IsTruncated>false</IsTruncated>")},
		}
		known := policies
		if granted {
			known = append([]knownPolicy{{"key-targets", grant}}, known...)
		}
		for _, policy := range known {
			steps = append(steps, step{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy.name}}, 200, response("iam", "GetRolePolicy", "<RoleName>reader</RoleName><PolicyName>"+policy.name+"</PolicyName><PolicyDocument>"+url.QueryEscape(policy.text)+"</PolicyDocument>")})
		}
		keys := metadata(userKey, "Active", date)
		if newStatus != "" {
			keys = metadata(newKey, newStatus, newDate) + keys
		}
		keyStep := step{rootKey, "ListAccessKeys", url.Values{"UserName": {name}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata>"+keys+"</AccessKeyMetadata><IsTruncated>false</IsTruncated>")}
		steps = append(steps,
			step{rootKey, "ListRolePolicies", url.Values{"RoleName": {other}}, 200, response("iam", "ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
			step{rootKey, "GetUser", url.Values{"UserName": {name}}, 200, response("iam", "GetUser", "<User>"+userXML+"</User>")}, keyStep)
		if granted {
			keyStep.signer = sessionKey
			steps = append(steps, keyStep)
		}
		return append(steps, step{sessionKey, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[1])+"</Role>")}, userIdentity, sessionIdentity)
	}
	baseline, granted := state(false, ""), state(true, "")
	put := step{rootKey, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"key-targets"}, "PolicyDocument": {grant}}, 200, response("iam", "PutRolePolicy", "")}
	deletePolicy := step{rootKey, "DeleteRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"key-targets"}}, 200, response("iam", "DeleteRolePolicy", "")}
	deleteKey := step{rootKey, "DeleteAccessKey", url.Values{"UserName": {name}, "AccessKeyId": {newKey}}, 200, response("iam", "DeleteAccessKey", "")}
	plan := append(append([]step(nil), baseline...), put)
	plan = append(plan, granted...)
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	for _, action := range []string{"CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey"} {
		for _, empty := range []bool{false, true} {
			params := url.Values{}
			if action == "UpdateAccessKey" || action == "DeleteAccessKey" {
				params.Set("AccessKeyId", userKey)
			}
			if action == "UpdateAccessKey" {
				params.Set("Status", "Inactive")
			}
			if empty {
				params.Set("UserName", "")
			}
			plan = append(plan, step{sessionKey, action, params, 400, validation})
			plan = append(plan, granted...)
		}
	}
	createBody := response("iam", "CreateAccessKey", "<AccessKey><UserName>issuer</UserName><AccessKeyId>"+newKey+"</AccessKeyId><SecretAccessKey>"+strings.Repeat("t", 40)+"</SecretAccessKey><Status>Active</Status><CreateDate>"+newDate.Format(time.RFC3339)+"</CreateDate></AccessKey>")
	newIdentity := identity(newKey, "id-issuer", *user.Arn)
	deniedIdentity := step{newKey, "GetCallerIdentity", url.Values{}, 403, syntheticError(queryNamespace("sts"), "Sender", "UnrecognizedClientException", id)}
	plan = append(plan, step{sessionKey, "CreateAccessKey", url.Values{"UserName": {name}}, 200, createBody}, newIdentity)
	plan = append(plan, state(true, "Active")...)
	for _, status := range []string{"Inactive", "Active"} {
		control := newIdentity
		if status == "Inactive" {
			control = deniedIdentity
		}
		plan = append(plan, step{sessionKey, "UpdateAccessKey", url.Values{"UserName": {name}, "AccessKeyId": {newKey}, "Status": {status}}, 200, response("iam", "UpdateAccessKey", "")}, control)
		plan = append(plan, state(true, status)...)
	}
	removed := deleteKey
	removed.signer = sessionKey
	plan = append(plan, removed, deniedIdentity)
	plan = append(plan, granted...)
	plan = append(plan, deletePolicy)
	plan = append(plan, baseline...)
	if len(plan) != 194 {
		t.Fatal("wrong independent passing request bound")
	}
	type scenario struct {
		name               string
		at                 int
		status             int
		body, header       string
		lost, cancel, pass bool
		cleanupKeyFails    bool
	}
	corrupt := func(body string) string {
		for _, token := range []string{"<RoleId>id-reader", "<PolicyName>", "<member>read", "<PolicyDocument>", "<UserId>id-issuer", "<UserId>id-reader:session", "<UserName>issuer", "<AccessKeyId>"} {
			if strings.Contains(body, token) {
				return strings.Replace(body, token, token+"changed", 1)
			}
		}
		return strings.Replace(body, "<PolicyNames>", "<PolicyNames><member>unexpected</member>", 1)
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}}
	for negative := 0; negative < 8; negative++ {
		at := 23 + negative*13
		scenarios = append(scenarios, scenario{name: "accepted-target-" + strconv.Itoa(negative), at: at, status: 200, body: validation})
		for i, v := range granted {
			scenarios = append(scenarios, scenario{name: "rejection-preservation-" + strconv.Itoa(negative) + "-" + strconv.Itoa(i), at: at + 1 + i, status: 200, body: corrupt(v.body)})
		}
	}
	for _, at := range []int{10, 23, 49, 75, 101, 127, 128, 141, 142, 155, 156, 169, 170} {
		scenarios = append(scenarios, scenario{name: "lost-response-" + strconv.Itoa(at), at: at, lost: true}, scenario{name: "cancellation-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
	}
	for _, bounds := range []struct{ start, count int }{{0, 10}, {11, 12}, {129, 12}, {143, 12}, {157, 12}, {171, 12}, {184, 10}} {
		for i := 0; i < bounds.count; i++ {
			at := bounds.start + i
			scenarios = append(scenarios, scenario{name: "state-failure-" + strconv.Itoa(at), at: at, status: 500, body: syntheticError(queryNamespace("iam"), "Receiver", "InternalFailure", id)})
			scenarios = append(scenarios, scenario{name: "changed-state-" + strconv.Itoa(at), at: at, status: 200, body: corrupt(plan[at].body)})
		}
	}
	scenarios = append(scenarios,
		scenario{name: "wrong-error-code", at: 23, status: 400, body: syntheticError(queryNamespace("iam"), "Sender", "MalformedPolicyDocument", id)},
		scenario{name: "wrong-error-status", at: 23, status: 403, body: validation},
		scenario{name: "wrong-error-namespace", at: 23, status: 400, body: syntheticError(queryNamespace("sts"), "Sender", "ValidationError", id)},
		scenario{name: "uncorrelated-id", at: 23, status: 400, body: validation, header: "fedcba9876543210fedcba9876543210"},
		scenario{name: "missing-error-message", at: 23, status: 400, body: strings.Replace(validation, "<Message>A &amp; B are invalid.</Message>", "", 1)},
		scenario{name: "wrong-new-key-user", at: 127, status: 200, body: strings.Replace(createBody, "<UserName>issuer", "<UserName>foreign", 1)},
		scenario{name: "reused-key-id", at: 127, status: 200, body: strings.Replace(createBody, newKey, userKey, 1)},
		scenario{name: "reused-secret", at: 127, status: 200, body: strings.Replace(createBody, strings.Repeat("t", 40), strings.Repeat("s", 40), 1)},
		scenario{name: "missing-secret", at: 127, status: 200, body: strings.Replace(createBody, "<SecretAccessKey>"+strings.Repeat("t", 40)+"</SecretAccessKey>", "", 1)},
		scenario{name: "wrong-new-identity", at: 128, status: 200, body: strings.Replace(newIdentity.body, "id-issuer", "foreign-id", 1)},
		scenario{name: "owned-key-cleanup-fails", at: 128, status: 200, body: strings.Replace(newIdentity.body, "id-issuer", "foreign-id", 1), cleanupKeyFails: true},
		scenario{name: "inactive-key-still-works", at: 142, status: 200, body: newIdentity.body},
		scenario{name: "reactivated-key-rejects", at: 156, status: 403, body: deniedIdentity.body},
		scenario{name: "deleted-key-still-works", at: 170, status: 200, body: newIdentity.body},
		scenario{name: "policy-cleanup-fails", at: 183, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)},
		scenario{name: "policy-name-preexists", at: 1, status: 200, body: strings.Replace(baseline[1].body, "<member>read</member>", "<member>key-targets</member><member>read</member>", 1)})
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			finalStart := 183
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 183 {
					steps = steps[:tc.at+1]
					finalStart = len(steps)
					if tc.at >= 10 {
						if tc.at > 127 && tc.at <= 169 {
							cleanup := deleteKey
							if tc.cleanupKeyFails {
								cleanup.status = 403
								cleanup.body = syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)
							}
							steps = append(steps, cleanup)
						}
						steps = append(steps, deletePolicy)
						steps = append(steps, baseline...)
					}
				} else if tc.at > 183 {
					steps = steps[:tc.at+1]
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected/unbounded session key request")
				}
				at, expected := index, steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("cleanup reused canceled context")
				}
				if at >= finalStart && (tc.at < 0 || tc.at >= 10) {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second {
						t.Fatal("cleanup lacks independent bounded deadline")
					}
				}
				service, version, host := "iam", "2010-05-08", "127.0.0.1:1"
				if expected.action == "GetCallerIdentity" {
					service, version, host = "sts", "2011-06-15", "127.0.0.1:2"
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				want := url.Values{"Action": {expected.action}, "Version": {version}}
				for field, values := range expected.params {
					want[field] = values
				}
				wantToken := ""
				if expected.signer == sessionKey {
					wantToken = token
				}
				auth := r.Header.Get("Authorization")
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != wantToken {
					t.Fatal("target, credential/token, endpoint or parameter oracle mismatch")
				}
				if tc.lost && at == tc.at {
					if tc.cancel {
						cancel()
						return nil, context.Canceled
					}
					return nil, context.DeadlineExceeded
				}
				header := id
				if at == tc.at && tc.header != "" {
					header = tc.header
				}
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {header}}, Body: io.NopCloser(strings.NewReader(expected.body)), Request: r}, nil
			})}
			bundle := Bundle{Account: account, Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2"}
			config := func(c aws.Credentials) aws.Config {
				return aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}
			}
			credentials := aws.Credentials{AccessKeyID: sessionKey, SecretAccessKey: "synthetic-only-secret", SessionToken: token}
			sdk := func(c aws.Credentials) *iam.Client {
				return iam.NewFromConfig(config(c), func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			makeSTS := func(c aws.Credentials) *sts.Client {
				return sts.NewFromConfig(config(c), func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			}
			passed := checkSessionKeyTargets(ctx, sdk(aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: "synthetic-only-secret"}), sdk(credentials), makeSTS(aws.Credentials{AccessKeyID: userKey, SecretAccessKey: "synthetic-only-secret"}), makeSTS(credentials), makeSTS, client, credentials, bundle, user, key, roles, policies, sessionID, sessionARN)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong result, ownership, finalization or request bound")
			}
		})
	}
}
