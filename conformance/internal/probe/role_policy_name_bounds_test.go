// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"fmt"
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
)

func TestRolePolicyNameLifecycleSDKSequenceAndCleanup(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	minimum := "_"
	maximum := "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" +
		"zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzz_+=,.@-A09"
	if len(maximum) != 128 {
		t.Fatal("wrong independent maximum policy fixture")
	}
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second, temporaryText := read+"\n\n", read+"\n"
	original := []knownPolicy{{"read", read}, {"second", second}}
	response := func(action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace("iam") + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, name := range names {
			body += "<member>" + name + "</member>"
		}
		return step{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("ListRolePolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(name, text string) step {
		return step{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {name}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>"+name+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action, name string) step {
		return step{"ADMIN", action, url.Values{"RoleName": {role}, "PolicyName": {name}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(name string) step {
		return step{"ADMIN", "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {name}, "PolicyDocument": {temporaryText}}, 200, response("PutRolePolicy", "")}
	}
	remove := func(name string) step {
		return step{"ADMIN", "DeleteRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {name}}, 200, response("DeleteRolePolicy", "")}
	}
	state := []step{
		{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		list("read", "second"), get("read", read), get("second", second),
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	// Manually ordered expected collections, independent of production sorting.
	withMinimum := []step{state[0], list(minimum, "read", "second"), get(minimum, temporaryText), state[2], state[3], state[4], state[5]}
	withMaximum := []step{state[0], list("read", "second", maximum), state[2], state[3], get(maximum, temporaryText), state[4], state[5]}
	plan := append([]step(nil), state...)
	plan = append(plan, absent("GetRolePolicy", minimum), absent("GetRolePolicy", maximum), put(minimum))
	plan = append(plan, withMinimum...)
	plan = append(plan, remove(minimum), absent("GetRolePolicy", minimum))
	plan = append(plan, state...)
	plan = append(plan, put(maximum))
	plan = append(plan, withMaximum...)
	plan = append(plan, remove(maximum), absent("GetRolePolicy", maximum))
	plan = append(plan, state...)
	cleanup := []step{absent("DeleteRolePolicy", minimum), absent("GetRolePolicy", minimum), absent("DeleteRolePolicy", maximum), absent("GetRolePolicy", maximum)}
	cleanup = append(cleanup, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 50 {
		t.Fatal("wrong independent lifecycle bound")
	}
	type scenario struct {
		name                    string
		at, status              int
		body, header            string
		lost, cancel, committed bool
		pass                    bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true},
		{name: "minimum-preexisting", at: 6, status: 200, body: get(minimum, temporaryText).body},
		{name: "maximum-preexisting", at: 7, status: 200, body: get(maximum, temporaryText).body},
		{name: "lost-committed-write", at: 8, lost: true, committed: true},
		{name: "deleted-minimum-still-readable", at: 17, status: 200, body: get(minimum, temporaryText).body},
		{name: "deleted-maximum-still-readable", at: 33, status: 200, body: get(maximum, temporaryText).body},
		{name: "bad-absence-status", at: 6, status: 400, body: plan[6].body},
		{name: "bad-absence-code", at: 7, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{name: "bad-absence-metadata", at: 7, status: 404, body: plan[7].body, header: "invalid-header"},
	}
	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 8 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if plan[at].status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if plan[at].action == "GetRolePolicy" && plan[at].status == 200 {
			for field, change := range [][2]string{{"<RoleName>" + role + "</RoleName>", "<RoleName>wrong</RoleName>"}, {"<PolicyName>", "<PolicyName>wrong-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "document-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		if plan[at].action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if plan[at].action == "ListRoles" || plan[at].action == "GetRole" {
			for field, change := range [][2]string{{"id-reader", "changed-id"}, {*roles[1].Arn, "changed-arn"}, {"<Path>/reader/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {*roles[1].AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))}, {"<MaxSessionDuration>7200</MaxSessionDuration>", "<MaxSessionDuration>3600</MaxSessionDuration>"}, {"<Description>original reader</Description>", "<Description>changed</Description>"}} {
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
	}
	for at := 40; at < 44; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetRolePolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(plan[at].params.Get("PolicyName"), temporaryText).body})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			finalStart := 40
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 40 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 8 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 44 {
					steps = steps[:tc.at+1]
				}
				if tc.committed {
					steps[finalStart] = remove(minimum)
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected/unbounded lifecycle request")
				}
				at, expected := index, steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("cleanup reused canceled caller context")
				}
				if finalStart >= 0 && at >= finalStart {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second || r.Context().Value(callerContextKey{}) != nil {
						t.Fatal("cleanup lacks fresh bounded background context")
					}
				} else if r.Context().Value(callerContextKey{}) != true {
					t.Fatal("control lost caller context")
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				want := url.Values{"Action": {expected.action}, "Version": {"2010-05-08"}}
				for key, values := range expected.params {
					want[key] = values
				}
				token := ""
				if expected.signer == "SESSION" {
					token = "synthetic-session-token"
				}
				auth := r.Header.Get("Authorization")
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != "127.0.0.1:1" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/iam/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatal("lifecycle form, signer, target or session token differs from independent oracle")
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
			sdk := func(key, token string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			}
			passed := checkRolePolicyNameLifecycle(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), roles, original)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestRolePolicyNamePreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "minimum-original", "maximum-original", "missing-role", "missing-policy", "unordered-policies"} {
		t.Run(mode, func(t *testing.T) {
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader")}}
			original := []knownPolicy{{"read", "synthetic-read"}, {"second", "synthetic-second"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-token"}
			switch mode {
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "minimum-original":
				original[0].name = "_"
			case "maximum-original":
				original[1].name = strings.Repeat("z", 118) + "_+=,.@-A09"
			case "missing-role":
				roles = roles[:1]
			case "missing-policy":
				original = original[:1]
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid preflight reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
				Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return bootstrap, nil })},
				func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			if checkRolePolicyNameBounds(context.Background(), sdk, sdk, client, bootstrap, issued, Bundle{}, roles, original) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}
