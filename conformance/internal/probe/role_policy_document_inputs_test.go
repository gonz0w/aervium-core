// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func TestRolePolicyDocumentLifecycleSDKSequenceAndCleanup(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	const name = "document-input"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	latin := "\t\r\n " + `{"Id":" ~` + string([]rune{0x7f, 0x80, 0xe9, 0xff}) + `<>&",` + read[1:] + "\r\n\t"
	escaped := `{"Id":"\u0100\ud83d\ude00",` + read[1:]
	documents := []string{latin, escaped, strings.Repeat(" ", 131072-len(latin)+3) + latin}
	if len(documents[2]) != 131075 {
		t.Fatal("wrong independent character/byte maximum")
	}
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
	put := func(name, text string) step {
		return step{"ADMIN", "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {name}, "PolicyDocument": {text}}, 200, response("PutRolePolicy", "")}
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
	// Manually ordered policy collection, independent of production sorting.
	plan := append([]step(nil), state...)
	plan = append(plan, absent("GetRolePolicy", name))
	for _, text := range documents {
		plan = append(plan, put(name, text), state[0], list(name, "read", "second"), get(name, text), state[2], state[3], state[4], state[5], remove(name), absent("GetRolePolicy", name))
		plan = append(plan, state...)
	}
	cleanup := []step{absent("DeleteRolePolicy", name), absent("GetRolePolicy", name)}
	cleanup = append(cleanup, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 63 {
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
		{name: "preexisting", at: 6, status: 200, body: get(name, latin).body},
		{name: "lost-committed-write", at: 7, lost: true, committed: true},
		{name: "first-deleted-still-readable", at: 16, status: 200, body: get(name, latin).body},
		{name: "second-deleted-still-readable", at: 32, status: 200, body: get(name, escaped).body},
		{name: "maximum-deleted-still-readable", at: 48, status: 200, body: get(name, documents[2]).body},
		{name: "bad-absence-status", at: 6, status: 400, body: plan[6].body},
		{name: "bad-absence-code", at: 6, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{name: "bad-absence-metadata", at: 6, status: 404, body: plan[6].body, header: "invalid-header"},
	}
	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 7 {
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
			for field, change := range [][2]string{{"<RoleName>" + role + "</RoleName>", "<RoleName>changed</RoleName>"}, {"</Description>", "</Description><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>unexpected</PermissionsBoundaryArn></PermissionsBoundary>"}, {"id-reader", "changed-id"}, {*roles[1].Arn, "changed-arn"}, {"<Path>/reader/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {*roles[1].AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))}, {"<MaxSessionDuration>7200</MaxSessionDuration>", "<MaxSessionDuration>3600</MaxSessionDuration>"}, {"<Description>original reader</Description>", "<Description>changed</Description>"}} {
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
	}
	for at := 55; at < 57; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetRolePolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(name, latin).body})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			finalStart := 55
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 55 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 7 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 57 {
					steps = steps[:tc.at+1]
				}
				if tc.committed {
					steps[finalStart] = remove(name)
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
			passed := checkRolePolicyDocumentLifecycle(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), roles, original)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestRolePolicyDocumentPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "owned-original", "missing-role", "missing-policy", "unordered-policies", "missing-client", "missing-admin", "missing-session", "invalid-json", "existing-id", "over-limit-original", "nonobject", "escaped-limit-original", "near-limit-original", "invalid-utf8"} {
		t.Run(mode, func(t *testing.T) {
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader")}}
			original := []knownPolicy{{"read", `{"Version":"2012-10-17","Statement":{}}`}, {"second", "synthetic-second"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-token"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid preflight reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := func(key, token string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
					})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			}
			admin, session := sdk("ADMIN", ""), sdk("SESSION", issued.SessionToken)
			switch mode {
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "owned-original":
				original[0].name = "document-input"
			case "missing-role":
				roles = roles[:1]
			case "missing-policy":
				original = original[:1]
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "invalid-json":
				original[0].text = "not-json"
			case "existing-id":
				original[0].text = `{"Id":"original","Version":"2012-10-17","Statement":{}}`
			case "over-limit-original":
				original[0].text = `{"Pad":"` + strings.Repeat("x", 131073) + `"}`
			case "nonobject":
				original[0].text = "null"
			case "escaped-limit-original":
				original[0].text = `{"Pad":"` + strings.Repeat("x", 131047-len(`{"Pad":""}`)) + `"}`
			case "near-limit-original":
				original[0].text = `{"Pad":"` + strings.Repeat("x", 131072-len(`{"Pad":""}`)) + `"}`
			case "invalid-utf8":
				original[0].text = "{\xff}"
			}
			bundle := Bundle{IAMEndpoint: "https://127.0.0.1:1", Region: "us-east-1"}
			if checkRolePolicyDocumentInputs(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original) ||
				checkRolePolicyDocumentRejections(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}

func TestRolePolicyQuotaSDKSequenceAndCleanup(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	const rootKey, firstKey = "ADMIN", "SESSION"
	original := []knownPolicy{{"read", read}, {"second", second}}

	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	const owned, spill = "quota-input", "quota-spill"
	// All executable source text is compact ASCII. The second original's trailing
	// whitespace contributes no quota; literal é distinguishes characters/bytes.
	padding := 10240 - 3*len(read) - 8
	withID := func(n int) string { return `{"Id":"` + strings.Repeat("é", n) + `",` + read[1:] }
	near, at, over := withID(padding-1), withID(padding), withID(padding+1)
	space := "\t\r\n " + at + "\n\t "
	if padding < 1 || len(at) <= 10240 {
		t.Fatal("bad independent aggregate character/byte fixture")
	}
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, policy := range names {
			body += "<member>" + policy + "</member>"
		}
		return step{rootKey, "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("iam", "ListRolePolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(policy, text string) step {
		return step{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>"+policy+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action, policy string) step {
		return step{rootKey, action, url.Values{"RoleName": {role}, "PolicyName": {policy}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(policy, text string) step {
		return step{rootKey, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}, "PolicyDocument": {text}}, 200, response("iam", "PutRolePolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}}, 200, response("iam", "DeleteRolePolicy", "")}
	}
	state := []step{
		{rootKey, "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		list("read", "second"), get("read", read), get("second", second),
		{rootKey, "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("iam", "ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{firstKey, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	current := func(policy, text string) []step {
		out := []step{state[0], list(policy, "read", "second"), get(policy, text)}
		return append(out, state[2:]...)
	}
	plan := append([]step(nil), state...)
	plan = append(plan, absent("GetRolePolicy", owned), absent("GetRolePolicy", spill))
	control := func(policy, text string, reads []step) {
		for _, signer := range []string{rootKey, firstKey} {
			code, status := "LimitExceeded", 409
			if signer == firstKey {
				code, status = "AccessDenied", 403
			}
			plan = append(plan, step{signer, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
			plan = append(plan, reads...)
		}
	}
	control(owned, over, state)
	for _, text := range []string{near, at, at, space} {
		plan = append(plan, put(owned, text))
		plan = append(plan, current(owned, text)...)
	}
	control(owned, over, current(owned, space))
	control(spill, read, current(owned, space))
	plan = append(plan, remove(owned), absent("GetRolePolicy", owned))
	plan = append(plan, state...)
	plan = append(plan, put(spill, at))
	plan = append(plan, current(spill, at)...)
	plan = append(plan, remove(spill), absent("GetRolePolicy", spill))
	plan = append(plan, state...)
	cleanup := []step{absent("DeleteRolePolicy", owned), absent("GetRolePolicy", owned), absent("DeleteRolePolicy", spill), absent("GetRolePolicy", spill)}
	cleanup = append(cleanup, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 120 {
		t.Fatal("wrong independent quota request bound")
	}
	type scenario struct {
		name            string
		at, status      int
		body, header    string
		lost, cancel    bool
		committedPolicy string
		pass            bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true},
		{name: "preexisting-first", at: 6, status: 200, body: get(owned, near).body},
		{name: "preexisting-second", at: 7, status: 200, body: get(spill, near).body},
		{name: "lost-committed-first-write", at: 22, lost: true, committedPolicy: owned},
		{name: "accepted-committed-rejection", at: 8, status: 200, body: response("iam", "PutRolePolicy", ""), committedPolicy: owned},
		{name: "lost-committed-spill-write", at: 94, lost: true, committedPolicy: spill},
		{name: "deleted-still-readable", at: 87, status: 200, body: get(owned, space).body},
		{name: "spill-deleted-still-readable", at: 103, status: 200, body: get(spill, at).body},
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
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>wrong-"}, {"<PolicyName>", "<PolicyName>wrong-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "document-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		if plan[at].action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"<member>" + owned + "</member>", ""}, {"<member>" + spill + "</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if plan[at].action == "ListRoles" || plan[at].action == "GetRole" {
			for index, known := range roles {
				for field, change := range [][2]string{
					{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"},
					{"<Path>" + *known.Path + "</Path>", "<Path>/changed/</Path>"},
					{date.Format(time.RFC3339), "2020-01-01T00:00:00Z"},
					{*known.AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))},
					{"<MaxSessionDuration>" + strconv.Itoa(int(*known.MaxSessionDuration)) + "</MaxSessionDuration>", "<MaxSessionDuration>1000</MaxSessionDuration>"},
					{"<Description>" + *known.Description + "</Description>", "<Description>changed</Description>"},
					{"</Description>", "</Description><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>unexpected</PermissionsBoundaryArn></PermissionsBoundary>"},
				} {
					body := strings.Replace(plan[at].body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
					if body != plan[at].body {
						scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
		}
	}
	for _, at := range []int{8, 15, 54, 62, 70, 78} {
		for _, bad := range []struct {
			label        string
			status       int
			body, header string
		}{
			{"accepted", 200, response("iam", "PutRolePolicy", ""), ""},
			{"wrong-code", plan[at].status, syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id), ""},
			{"wrong-status", 400, plan[at].body, ""},
			{"wrong-namespace", plan[at].status, strings.Replace(plan[at].body, queryNamespace("iam"), queryNamespace("sts"), 1), ""},
			{"uncorrelated-id", plan[at].status, plan[at].body, "fedcba9876543210fedcba9876543210"},
			{"missing-message", plan[at].status, strings.Replace(plan[at].body, "<Message>A &amp; B are invalid.</Message>", "", 1), ""},
		} {
			scenarios = append(scenarios, scenario{name: bad.label + "-" + strconv.Itoa(at), at: at, status: bad.status, body: bad.body, header: bad.header})
		}
	}
	for at := 110; at < 114; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetRolePolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(plan[at].params.Get("PolicyName"), space).body})
		}
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 110
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 110 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 8 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 114 {
					steps = steps[:tc.at+1]
				}
				if tc.committedPolicy != "" {
					slot := finalStart
					if tc.committedPolicy == spill {
						slot += 2
					}
					steps[slot] = remove(tc.committedPolicy)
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
				service, version, host := "iam", "2010-05-08", "127.0.0.1:1"
				token := ""
				if expected.signer == firstKey {
					token = "synthetic-session-token"
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				want := url.Values{"Action": {expected.action}, "Version": {version}}
				for key, values := range expected.params {
					want[key] = values
				}
				auth := r.Header.Get("Authorization")
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatal("input inventory, endpoint/version or authenticated key differs from independent oracle")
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
			bootstrap := aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: "synthetic-only-secret"}
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2", Region: "us-east-1"}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					token := ""
					if key == firstKey {
						token = "synthetic-session-token"
					}
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			issued := aws.Credentials{AccessKeyID: firstKey, SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			passed := checkRolePolicyQuota(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, issued, bundle, roles, original)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestRolePolicyQuotaPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-bootstrap-key", "missing-bootstrap-secret", "missing-issued-key", "missing-issued-secret",
		"missing-role", "missing-role-name", "duplicate-role", "missing-policy", "empty-policy-name", "unordered-policies", "owned-first", "owned-spill",
		"missing-client", "missing-admin", "missing-session", "invalid-json", "existing-id", "invalid-second", "invalid-second-utf8", "invalid-utf8", "nonobject", "no-quota-room", "whitespace-model-room"} {
		t.Run(mode, func(t *testing.T) {
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader")}}
			read := `{"Version":"2012-10-17","Statement":{}}`
			original := []knownPolicy{{"read", read}, {"second", read + "\n\n"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-token"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid quota preflight reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
					})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			admin, session := sdk("ADMIN"), sdk("SESSION")
			switch mode {
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "missing-bootstrap-key":
				bootstrap.AccessKeyID = ""
			case "missing-bootstrap-secret":
				bootstrap.SecretAccessKey = ""
			case "missing-issued-key":
				issued.AccessKeyID = ""
			case "missing-issued-secret":
				issued.SecretAccessKey = ""
			case "missing-role":
				roles = roles[:1]
			case "missing-role-name":
				roles[0].RoleName = nil
			case "duplicate-role":
				roles[0].RoleName = roles[1].RoleName
			case "missing-policy":
				original = original[:1]
			case "empty-policy-name":
				original[0].name = ""
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			case "owned-first":
				original[0].name = "quota-input"
			case "owned-spill":
				original[0].name = "quota-spill"
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "invalid-json":
				original[0].text = "not-json"
			case "existing-id":
				original[0].text = `{"Id":"original","Statement":{}}`
			case "invalid-second":
				original[1].text = "null"
			case "invalid-second-utf8":
				original[1].text = "{\xff}"
			case "invalid-utf8":
				original[0].text = "{\xff}"
			case "nonobject":
				original[0].text = "null"
			case "no-quota-room":
				original[0].text = `{"Pad":"` + strings.Repeat("x", 10240) + `"}`
			case "whitespace-model-room":
				original[0].text = "{" + strings.Repeat(" ", 131072-len(read)) + read[1:]
			}
			bundle := Bundle{Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			if checkRolePolicyQuota(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original) {
				t.Fatal("invalid quota preflight passed")
			}
		})
	}
}

func TestRolePolicyCountSDKSequenceAndCleanup(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	const rootKey, firstKey = "ADMIN", "SESSION"
	original := []knownPolicy{{"read", read}, {"second", second}}

	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	const owned, spill = "count-00", "count-08"
	names := []string{"count-00", "count-01", "count-02", "count-03", "count-04", "count-05", "count-06", "count-07", "count-08"}
	space := "\t\r\n " + read + "\n\t "
	if 11*len(read) >= 10240 {
		t.Fatal("count fixture overlaps aggregate limit")
	}
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, policy := range names {
			body += "<member>" + policy + "</member>"
		}
		return step{rootKey, "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("iam", "ListRolePolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(policy, text string) step {
		return step{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>"+policy+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action, policy string) step {
		return step{rootKey, action, url.Values{"RoleName": {role}, "PolicyName": {policy}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(policy, text string) step {
		return step{rootKey, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}, "PolicyDocument": {text}}, 200, response("iam", "PutRolePolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}}, 200, response("iam", "DeleteRolePolicy", "")}
	}
	state := []step{
		{rootKey, "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		list("read", "second"), get("read", read), get("second", second),
		{rootKey, "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("iam", "ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{firstKey, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	current := func(docs map[string]string) []step {
		keys := make([]string, 0, len(docs))
		for name := range docs {
			keys = append(keys, name)
		}
		sort.Strings(keys)
		out := []step{state[0], list(append(keys, "read", "second")...)}
		for _, name := range keys {
			out = append(out, get(name, docs[name]))
		}
		return append(out, state[2:]...)
	}
	plan := append([]step(nil), state...)
	for _, name := range names {
		plan = append(plan, absent("GetRolePolicy", name))
	}
	docs := map[string]string{}
	for _, name := range names[:8] {
		docs[name] = read
		plan = append(plan, put(name, read))
		plan = append(plan, current(docs)...)
	}
	for _, text := range []string{read, space} {
		docs[owned] = text
		plan = append(plan, put(owned, text))
		plan = append(plan, current(docs)...)
	}
	for _, text := range []string{read, "0"} {
		for _, signer := range []string{rootKey, firstKey} {
			code, status := "LimitExceeded", 409
			if text == "0" {
				code, status = "MalformedPolicyDocument", 400
			}
			if signer == firstKey {
				code, status = "AccessDenied", 403
			}
			plan = append(plan, step{signer, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {spill}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
			plan = append(plan, current(docs)...)
		}
	}
	plan = append(plan, remove(owned), absent("GetRolePolicy", owned))
	delete(docs, owned)
	plan = append(plan, current(docs)...)
	plan = append(plan, put(spill, read))
	docs[spill] = read
	plan = append(plan, current(docs)...)
	cleanup := make([]step, 0, 24)
	for _, name := range names {
		if _, exists := docs[name]; exists {
			cleanup = append(cleanup, remove(name))
		} else {
			cleanup = append(cleanup, absent("DeleteRolePolicy", name))
		}
		cleanup = append(cleanup, absent("GetRolePolicy", name))
	}
	cleanup = append(cleanup, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 251 {
		t.Fatal("wrong independent count request bound")
	}
	type scenario struct {
		name            string
		at, status      int
		body, header    string
		lost, cancel    bool
		committedPolicy string
		pass            bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true},
		{name: "lost-committed-first-write", at: 15, lost: true, committedPolicy: owned},
		{name: "lost-committed-last-fill", at: 92, lost: true, committedPolicy: "count-07"},
		{name: "accepted-committed-overflow", at: 137, status: 200, body: response("iam", "PutRolePolicy", ""), committedPolicy: spill},
		{name: "lost-committed-reclaimed-write", at: 212, lost: true, committedPolicy: spill},
		{name: "deleted-still-readable", at: 198, status: 200, body: get(owned, space).body},
	}
	for index, name := range names {
		scenarios = append(scenarios, scenario{name: "preexisting-" + name, at: 6 + index, status: 200, body: get(name, read).body})
	}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 15 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if plan[at].status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if plan[at].action == "GetRolePolicy" && plan[at].status == 200 {
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>wrong-"}, {"<PolicyName>", "<PolicyName>wrong-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "document-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		if plan[at].action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"<member>" + owned + "</member>", ""}, {"<member>" + spill + "</member>", ""}, {"<member>count-07</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if plan[at].action == "ListRoles" || plan[at].action == "GetRole" {
			for index, known := range roles {
				for field, change := range [][2]string{
					{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"},
					{"<Path>" + *known.Path + "</Path>", "<Path>/changed/</Path>"},
					{date.Format(time.RFC3339), "2020-01-01T00:00:00Z"},
					{*known.AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))},
					{"<MaxSessionDuration>" + strconv.Itoa(int(*known.MaxSessionDuration)) + "</MaxSessionDuration>", "<MaxSessionDuration>1000</MaxSessionDuration>"},
					{"<Description>" + *known.Description + "</Description>", "<Description>changed</Description>"},
					{"</Description>", "</Description><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>unexpected</PermissionsBoundaryArn></PermissionsBoundary>"},
				} {
					body := strings.Replace(plan[at].body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
					if body != plan[at].body {
						scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
		}
	}
	for _, at := range []int{137, 152, 167, 182} {
		for _, bad := range []struct {
			label        string
			status       int
			body, header string
		}{
			{"accepted", 200, response("iam", "PutRolePolicy", ""), ""},
			{"wrong-code", plan[at].status, syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id), ""},
			{"wrong-status", 500, plan[at].body, ""},
			{"wrong-namespace", plan[at].status, strings.Replace(plan[at].body, queryNamespace("iam"), queryNamespace("sts"), 1), ""},
			{"uncorrelated-id", plan[at].status, plan[at].body, "fedcba9876543210fedcba9876543210"},
			{"missing-message", plan[at].status, strings.Replace(plan[at].body, "<Message>A &amp; B are invalid.</Message>", "", 1), ""},
		} {
			scenarios = append(scenarios, scenario{name: bad.label + "-" + strconv.Itoa(at), at: at, status: bad.status, body: bad.body, header: bad.header})
		}
	}
	for at := 227; at < 245; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetRolePolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(plan[at].params.Get("PolicyName"), space).body})
		}
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 227
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 227 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 15 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
						// Independently reconstruct committed fixed-name state up to the fault.
						live := map[string]bool{}
						for _, done := range plan[:tc.at] {
							if done.status == 200 {
								switch done.action {
								case "PutRolePolicy":
									live[done.params.Get("PolicyName")] = true
								case "DeleteRolePolicy":
									delete(live, done.params.Get("PolicyName"))
								}
							}
						}
						if tc.committedPolicy != "" {
							live[tc.committedPolicy] = true
						}
						for index, name := range names {
							if live[name] {
								steps[finalStart+2*index] = remove(name)
							} else {
								steps[finalStart+2*index] = absent("DeleteRolePolicy", name)
							}
						}
					}
				} else if tc.at >= 245 {
					steps = steps[:tc.at+1]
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
				service, version, host := "iam", "2010-05-08", "127.0.0.1:1"
				token := ""
				if expected.signer == firstKey {
					token = "synthetic-session-token"
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				want := url.Values{"Action": {expected.action}, "Version": {version}}
				for key, values := range expected.params {
					want[key] = values
				}
				auth := r.Header.Get("Authorization")
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatal("input inventory, endpoint/version or authenticated key differs from independent oracle")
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
			bootstrap := aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: "synthetic-only-secret"}
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2", Region: "us-east-1"}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					token := ""
					if key == firstKey {
						token = "synthetic-session-token"
					}
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			issued := aws.Credentials{AccessKeyID: firstKey, SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			passed := checkRolePolicyCount(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, issued, bundle, roles, original)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestRolePolicyCountPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-bootstrap-key", "missing-bootstrap-secret", "missing-issued-key", "missing-issued-secret",
		"missing-role", "missing-role-name", "duplicate-role", "missing-policy", "empty-policy-name", "unordered-policies", "owned-first", "owned-spill",
		"missing-client", "missing-admin", "missing-session", "invalid-json", "invalid-second", "invalid-second-utf8", "invalid-utf8", "nonobject", "invalid-range", "case-fold-role", "model-overflow", "no-quota-room", "whitespace-model-room"} {
		t.Run(mode, func(t *testing.T) {
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader")}}
			read := `{"Version":"2012-10-17","Statement":{}}`
			original := []knownPolicy{{"read", read}, {"second", read + "\n\n"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-token"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid count preflight reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
					})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			admin, session := sdk("ADMIN"), sdk("SESSION")
			switch mode {
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "missing-bootstrap-key":
				bootstrap.AccessKeyID = ""
			case "missing-bootstrap-secret":
				bootstrap.SecretAccessKey = ""
			case "missing-issued-key":
				issued.AccessKeyID = ""
			case "missing-issued-secret":
				issued.SecretAccessKey = ""
			case "missing-role":
				roles = roles[:1]
			case "missing-role-name":
				roles[0].RoleName = nil
			case "duplicate-role":
				roles[0].RoleName = roles[1].RoleName
			case "missing-policy":
				original = original[:1]
			case "empty-policy-name":
				original[0].name = ""
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			case "owned-first":
				original[0].name = "count-00"
			case "owned-spill":
				original[0].name = "count-08"
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "invalid-json":
				original[0].text = "not-json"
			case "invalid-second":
				original[1].text = "null"
			case "invalid-second-utf8":
				original[1].text = "{\xff}"
			case "invalid-utf8":
				original[0].text = "{\xff}"
			case "invalid-range":
				original[0].text = `{"Pad":"𝄞"}`
			case "case-fold-role":
				roles[0].RoleName = aws.String("FIXTURE-READER")
			case "model-overflow":
				original[1].text = "{" + strings.Repeat(" ", 131073) + read[1:]
			case "nonobject":
				original[0].text = "null"
			case "no-quota-room":
				original[0].text = `{"Pad":"` + strings.Repeat("x", 10240) + `"}`
			case "whitespace-model-room":
				original[0].text = "{" + strings.Repeat(" ", 131072-len(read)) + read[1:]
			}
			bundle := Bundle{Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			if checkRolePolicyCount(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original) {
				t.Fatal("invalid count preflight passed")
			}
		})
	}
}

func TestRolePolicyGrammarSDKSequenceAndCleanup(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	const rootKey, firstKey = "ADMIN", "SESSION"
	original := []knownPolicy{{"read", read}, {"second", second}}

	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	const owned = "grammar-input"
	// Literal fixtures are independent of the production document generator.
	entry := `{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}`
	document := func(entries ...string) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.Join(entries, ",") + `]}`
	}
	object := `{"Version":"2012-10-17","Statement":` + entry + `}`
	repeated := make([]string, 65)
	for index := range repeated {
		repeated[index] = entry
	}
	space := "\t\r\n " + document(repeated[:64]...) + "\n\t "
	valid := []string{object,
		`{"Version":"2012-10-17","Id":"arrays","Statement":{"Sid":"one","Effect":"Deny","Action":["IAM:PUTROLEPOLICY","iam:DeleteRolePolicy"],"Resource":["*","*"]}}`,
		document(entry, entry), document(repeated[:64]...), space}
	invalid := []string{document(repeated...), `{"Version":"2012-10-17","Statement":[]}`,
		`{"Unknown":true,"Version":"2012-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Version":"2012-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Condition":{},"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","NotAction":"iam:PutRolePolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","NotResource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Principal":{"AWS":"*"},"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":["iam:PutRolePolicy",null],"Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":["*",0]}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:Get*","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"arn:aws:iam::` + account + `:role/*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"deny","Action":"iam:PutRolePolicy","Resource":"*"}}`,
		`{"Version":"2008-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Statement":{"Sid":null,"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`,
		`{"Id":null,"Version":"2012-10-17","Statement":` + entry + `}`}
	if len(valid) != 5 || len(invalid) != 17 || len(invalid[0])+len(read)+len(second) >= 10240 {
		t.Fatal("bad independent grammar/size fixture")
	}
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, policy := range names {
			body += "<member>" + policy + "</member>"
		}
		return step{rootKey, "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("iam", "ListRolePolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(policy, text string) step {
		return step{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>"+policy+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action, policy string) step {
		return step{rootKey, action, url.Values{"RoleName": {role}, "PolicyName": {policy}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(policy, text string) step {
		return step{rootKey, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}, "PolicyDocument": {text}}, 200, response("iam", "PutRolePolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}}, 200, response("iam", "DeleteRolePolicy", "")}
	}
	state := []step{
		{rootKey, "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		list("read", "second"), get("read", read), get("second", second),
		{rootKey, "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("iam", "ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{firstKey, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	current := func(policy, text string) []step {
		out := []step{state[0], list(policy, "read", "second"), get(policy, text)}
		return append(out, state[2:]...)
	}
	plan := append([]step(nil), state...)
	plan = append(plan, absent("GetRolePolicy", owned))
	for _, text := range valid {
		plan = append(plan, put(owned, text))
		plan = append(plan, current(owned, text)...)
	}
	rawIndices := []int{}
	for _, text := range invalid {
		for _, signer := range []string{rootKey, firstKey} {
			code, status := "MalformedPolicyDocument", 400
			if signer == firstKey {
				code, status = "AccessDenied", 403
			}
			rawIndices = append(rawIndices, len(plan))
			plan = append(plan, step{signer, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {owned}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
			plan = append(plan, current(owned, space)...)
		}
	}
	cleanup := []step{remove(owned), absent("GetRolePolicy", owned)}
	cleanup = append(cleanup, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 327 {
		t.Fatal("wrong independent grammar request bound")
	}
	type scenario struct {
		name            string
		at, status      int
		body, header    string
		lost, cancel    bool
		committedPolicy string
		pass            bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true},
		{name: "preexisting", at: 6, status: 200, body: get(owned, space).body},
		{name: "lost-committed-first-write", at: 7, lost: true, committedPolicy: owned},
		{name: "lost-committed-final-replacement", at: 39, lost: true, committedPolicy: owned},
		{name: "cleanup-still-readable", at: 320, status: 200, body: get(owned, space).body},
	}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 7 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if plan[at].status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if plan[at].action == "GetRolePolicy" && plan[at].status == 200 {
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>wrong-"}, {"<PolicyName>", "<PolicyName>wrong-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "document-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		if plan[at].action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"<member>" + owned + "</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if plan[at].action == "ListRoles" || plan[at].action == "GetRole" {
			for index, known := range roles {
				for field, change := range [][2]string{
					{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"},
					{"<Path>" + *known.Path + "</Path>", "<Path>/changed/</Path>"},
					{date.Format(time.RFC3339), "2020-01-01T00:00:00Z"},
					{*known.AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))},
					{"<MaxSessionDuration>" + strconv.Itoa(int(*known.MaxSessionDuration)) + "</MaxSessionDuration>", "<MaxSessionDuration>1000</MaxSessionDuration>"},
					{"<Description>" + *known.Description + "</Description>", "<Description>changed</Description>"},
					{"</Description>", "</Description><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>unexpected</PermissionsBoundaryArn></PermissionsBoundary>"},
				} {
					body := strings.Replace(plan[at].body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
					if body != plan[at].body {
						scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
		}
	}
	for _, at := range rawIndices {
		for _, bad := range []struct {
			label        string
			status       int
			body, header string
		}{
			{"accepted", 200, response("iam", "PutRolePolicy", ""), ""},
			{"wrong-code", plan[at].status, syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id), ""},
			{"wrong-status", 500, plan[at].body, ""},
			{"wrong-namespace", plan[at].status, strings.Replace(plan[at].body, queryNamespace("iam"), queryNamespace("sts"), 1), ""},
			{"uncorrelated-id", plan[at].status, plan[at].body, "fedcba9876543210fedcba9876543210"},
			{"missing-message", plan[at].status, strings.Replace(plan[at].body, "<Message>A &amp; B are invalid.</Message>", "", 1), ""},
		} {
			scenarios = append(scenarios, scenario{name: bad.label + "-" + strconv.Itoa(at), at: at, status: bad.status, body: bad.body, header: bad.header})
		}
	}
	for at := 319; at < 321; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetRolePolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(plan[at].params.Get("PolicyName"), space).body})
		}
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 319
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 319 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 7 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
						if tc.at == 7 && tc.committedPolicy == "" {
							steps[finalStart] = absent("DeleteRolePolicy", owned)
						}
					}
				} else if tc.at >= 321 {
					steps = steps[:tc.at+1]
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
				service, version, host := "iam", "2010-05-08", "127.0.0.1:1"
				token := ""
				if expected.signer == firstKey {
					token = "synthetic-session-token"
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				want := url.Values{"Action": {expected.action}, "Version": {version}}
				for key, values := range expected.params {
					want[key] = values
				}
				auth := r.Header.Get("Authorization")
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatal("input inventory, endpoint/version or authenticated key differs from independent oracle")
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
			bootstrap := aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: "synthetic-only-secret"}
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2", Region: "us-east-1"}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					token := ""
					if key == firstKey {
						token = "synthetic-session-token"
					}
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			issued := aws.Credentials{AccessKeyID: firstKey, SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			passed := checkRolePolicyGrammar(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, issued, bundle, roles, original)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestRolePolicyGrammarPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-bootstrap-key", "missing-bootstrap-secret", "missing-issued-key", "missing-issued-secret",
		"missing-role", "missing-role-name", "duplicate-role", "missing-policy", "empty-policy-name", "unordered-policies", "owned-first",
		"missing-client", "missing-admin", "missing-session", "invalid-json", "invalid-second", "invalid-second-utf8", "invalid-utf8", "nonobject", "invalid-range", "case-fold-role", "model-overflow", "no-quota-room"} {
		t.Run(mode, func(t *testing.T) {
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader")}}
			read := `{"Version":"2012-10-17","Statement":{}}`
			original := []knownPolicy{{"read", read}, {"second", read + "\n\n"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-token"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid grammar preflight reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
					})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			admin, session := sdk("ADMIN"), sdk("SESSION")
			switch mode {
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "missing-bootstrap-key":
				bootstrap.AccessKeyID = ""
			case "missing-bootstrap-secret":
				bootstrap.SecretAccessKey = ""
			case "missing-issued-key":
				issued.AccessKeyID = ""
			case "missing-issued-secret":
				issued.SecretAccessKey = ""
			case "missing-role":
				roles = roles[:1]
			case "missing-role-name":
				roles[0].RoleName = nil
			case "duplicate-role":
				roles[0].RoleName = roles[1].RoleName
			case "missing-policy":
				original = original[:1]
			case "empty-policy-name":
				original[0].name = ""
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			case "owned-first":
				original[0].name = "grammar-input"
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "invalid-json":
				original[0].text = "not-json"
			case "invalid-second":
				original[1].text = "null"
			case "invalid-second-utf8":
				original[1].text = "{\xff}"
			case "invalid-utf8":
				original[0].text = "{\xff}"
			case "invalid-range":
				original[0].text = `{"Pad":"𝄞"}`
			case "case-fold-role":
				roles[0].RoleName = aws.String("FIXTURE-READER")
			case "model-overflow":
				original[1].text = "{" + strings.Repeat(" ", 131073) + read[1:]
			case "nonobject":
				original[0].text = "null"
			case "no-quota-room":
				original[0].text = `{"Pad":"` + strings.Repeat("x", 10240) + `"}`
			}
			bundle := Bundle{Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			if checkRolePolicyGrammar(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original) {
				t.Fatal("invalid grammar preflight passed")
			}
		})
	}
}

func TestRoleArrayAuthorizationSDKSequenceAndRestoration(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}

	const rootKey, firstKey, sessionName = "ADMIN", "SESSION", "retained"
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"` + *roles[1].Arn + `"}}`
	second := read + "\n\n"
	original := []knownPolicy{{"read", read}, {"second", second}}
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	identityBody := response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-reader:retained</UserId><Arn>arn:aws:sts::"+account+":assumed-role/"+role+"/retained</Arn>")
	state := []step{
		{rootKey, "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		{rootKey, "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("iam", "ListRolePolicies", "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"second"}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(second)+"</PolicyDocument>")},
		{rootKey, "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("iam", "ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{firstKey, "GetCallerIdentity", url.Values{}, 200, identityBody},
	}
	// Literal documents and decisions, independent of the production constructor.
	root, own := *roles[0].Arn, *roles[1].Arn
	allow := `{"Effect":"Allow","Action":["IAM:GETROLE","iam:ListRolePolicies"],"Resource":["` + root + `","` + own + `"]}`
	selective := `{"Effect":"Deny","Action":"iam:GetRole","Resource":"` + own + `"}`
	allDeny := `{"Effect":"Deny","Action":["IAM:GETROLE","iam:ListRolePolicies"],"Resource":["` + root + `","` + own + `"]}`
	wrap := func(entry string) string { return `{"Version":"2012-10-17","Statement":` + entry + `}` }
	type decision struct {
		action  string
		target  int
		allowed bool
	}
	both := []decision{{"GetRole", 0, true}, {"GetRole", 1, true}, {"ListRolePolicies", 0, true}, {"ListRolePolicies", 1, true}, {"GetRole", -1, false}, {"GetRolePolicy", 1, false}}
	selectiveDecisions := []decision{{"GetRole", 0, true}, {"GetRole", 1, false}, {"ListRolePolicies", 0, true}, {"ListRolePolicies", 1, true}}
	denied := []decision{{"GetRole", 0, false}, {"GetRole", 1, false}, {"ListRolePolicies", 0, false}, {"ListRolePolicies", 1, false}}
	phases := []struct {
		text      string
		decisions []decision
	}{
		{wrap(allow), both},
		{wrap(`{"Effect":"Allow","Action":["IAM:LISTROLEPOLICIES","iam:GetRole"],"Resource":["` + own + `","` + root + `"]}`), both},
		{wrap(`{"Effect":"Allow","Action":["iam:GetRole"],"Resource":["` + root + `"]}`), []decision{{"GetRole", 0, true}, {"GetRole", 1, false}, {"ListRolePolicies", 0, false}, {"ListRolePolicies", 1, false}}},
		{wrap(`{"Effect":"Allow","Action":["iam:GetRole","iam:ListRolePolicies"],"Resource":["` + own + `"]}`), []decision{{"GetRole", 1, true}, {"ListRolePolicies", 1, true}, {"GetRole", 0, false}, {"ListRolePolicies", 0, false}}},
		{wrap("[" + allow + "," + selective + "]"), selectiveDecisions},
		{wrap("[" + selective + "," + allow + "]"), selectiveDecisions},
		{wrap("[" + allow + "," + allDeny + "]"), denied},
		{wrap(`[{"Effect":"Deny","Action":["IAM:LISTROLEPOLICIES","iam:GetRole"],"Resource":["` + own + `","` + root + `"]},` + allow + `]`), denied},
	}

	const editingDeny = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`
	put := func(policy, text string) step {
		return step{rootKey, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}, "PolicyDocument": {text}}, 200, response("iam", "PutRolePolicy", "")}
	}
	current := func(text, secondText string) []step {
		steps := append([]step(nil), state...)
		steps[2].body = response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")
		steps[3].body = response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(secondText)+"</PolicyDocument>")
		return steps
	}
	accessRestored := step{firstKey, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[1])+"</Role>")}
	plan := append(append([]step(nil), state...), accessRestored)
	putIndices := []int{len(plan)}
	plan = append(plan, put("second", editingDeny))
	plan = append(plan, current(read, editingDeny)...)
	rawIndices := map[int]bool{}
	allowedCount, deniedCount := 0, 0
	for _, phase := range phases {
		if len(phase.text)+len(editingDeny) > 10240 {
			t.Fatal("independent array fixture overlaps aggregate quota")
		}
		putIndices = append(putIndices, len(plan))
		plan = append(plan, put("read", phase.text))
		plan = append(plan, current(phase.text, editingDeny)...)
		for _, want := range phase.decisions {
			target := "array-absent"
			if want.target >= 0 {
				target = *roles[want.target].RoleName
			}
			params := url.Values{"RoleName": {target}}
			if want.action == "GetRolePolicy" {
				params.Set("PolicyName", "read")
			}
			if want.allowed {
				allowedCount++
				body := ""
				if want.action == "GetRole" {
					body = response("iam", "GetRole", "<Role>"+roleXML(roles[want.target])+"</Role>")
				} else if want.target == 0 {
					body = state[4].body
				} else {
					body = state[1].body
				}
				plan = append(plan, step{firstKey, want.action, params, 200, body})
			} else {
				deniedCount++
				v := step{firstKey, want.action, params, 403, syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)}
				plan = append(plan, v)
				rawIndices[len(plan)] = true
				plan = append(plan, v)
			}
			plan = append(plan, current(phase.text, editingDeny)...)
		}
	}
	normalEnd := len(plan)
	cleanup := append([]step{put("read", read), put("second", second)}, state...)
	cleanup = append(cleanup, accessRestored)
	plan = append(plan, cleanup...)
	if normalEnd != 341 || len(plan) != 350 || allowedCount != 17 || deniedCount != 19 || len(putIndices) != 9 || len(rawIndices) != 19 {
		t.Fatalf("wrong independent role array inventory: normal=%d total=%d allow=%d deny=%d puts=%d raw=%d", normalEnd, len(plan), allowedCount, deniedCount, len(putIndices), len(rawIndices))
	}
	type scenario struct {
		name               string
		at, status         int
		body, header       string
		lost, cancel, pass bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}, {name: "lost-first-committed-write", at: putIndices[0], lost: true}, {name: "lost-last-committed-write", at: putIndices[8], lost: true}}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 7 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if v.status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if v.status == 403 {
			scenarios = append(scenarios,
				scenario{name: "accepted-decision-" + strconv.Itoa(at), at: at, status: 200, body: response("iam", v.action, "")},
				scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
				scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 500, body: v.body},
				scenario{name: "invalid-header-" + strconv.Itoa(at), at: at, status: 403, body: v.body, header: "invalid-header"},
				scenario{name: "overlong-message-" + strconv.Itoa(at), at: at, status: 403, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "<Message>"+strings.Repeat("x", 1025)+"</Message>", 1)})
		}
		if rawIndices[at] {
			for _, change := range [][2]string{{queryNamespace("iam"), queryNamespace("sts")}, {"<Type>Sender</Type>", "<Type>Receiver</Type>"}, {id, "fedcba9876543210fedcba9876543210"}, {"<Message>A &amp; B are invalid.</Message>", ""}} {
				scenarios = append(scenarios, scenario{name: "raw-envelope-" + strconv.Itoa(at) + "-" + strconv.Itoa(len(scenarios)), at: at, status: 403, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
			scenarios = append(scenarios, scenario{name: "raw-header-correlation-" + strconv.Itoa(at), at: at, status: 403, body: v.body, header: "fedcba9876543210fedcba9876543210"})
		}
		if v.status != 200 {
			continue
		}
		if v.action == "GetRolePolicy" {
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "policy-text-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>read</member><member>second</member>", "<member>second</member><member>read</member>"}, {"<member>second</member>", "<member>read</member>"}, {"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(v.body, change[0], change[1], 1)
				if body != v.body {
					scenarios = append(scenarios, scenario{name: "policy-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}

		if v.action == "ListRoles" || v.action == "GetRole" {
			for index, known := range roles {
				for field, change := range [][2]string{
					{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"},
					{"<Path>" + *known.Path + "</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"},
					{*known.AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))},
					{"<MaxSessionDuration>" + strconv.Itoa(int(*known.MaxSessionDuration)) + "</MaxSessionDuration>", "<MaxSessionDuration>1000</MaxSessionDuration>"},
					{"<Description>" + *known.Description + "</Description>", "<Description>changed</Description>"},
					{"</Description>", "</Description><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>unexpected</PermissionsBoundaryArn></PermissionsBoundary>"},
					{"</Description>", "</Description><RoleLastUsed><Region>us-east-1</Region></RoleLastUsed>"},
					{"</Description>", "</Description><Tags><member><Key>unexpected</Key><Value>value</Value></member></Tags>"},
				} {
					body := strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
					if body != v.body {
						scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
			if v.action == "ListRoles" {
				for field, change := range [][2]string{{"<member>" + roleXML(roles[0]) + "</member>", ""}, {"<member>" + roleXML(roles[0]) + "</member><member>" + roleXML(roles[1]) + "</member>", "<member>" + roleXML(roles[1]) + "</member><member>" + roleXML(roles[0]) + "</member>"}, {"</Roles>", "<member>" + roleXML(roles[0]) + "</member></Roles>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
					scenarios = append(scenarios, scenario{name: "role-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
				}
			}
		}
		if v.action == "GetCallerIdentity" {
			for field, change := range [][2]string{{account, "999999999999"}, {"id-reader:retained", "changed-id"}, {"arn:aws:sts::" + account + ":assumed-role/" + role + "/retained", "changed-arn"}} {
				scenarios = append(scenarios, scenario{name: "identity-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := normalEnd
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < normalEnd {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 7 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				}
				if tc.at >= normalEnd+2 && tc.at < normalEnd+8 {
					steps = append(steps[:tc.at+1], accessRestored)
				}
				// The final session access attempt are independent cleanup stages.
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded role array request")
				}
				at, expected := index, steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("restoration reused canceled caller context")
				}
				if finalStart >= 0 && at >= finalStart {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second || r.Context().Value(callerContextKey{}) != nil {
						t.Fatal("restoration lacks fresh bounded background context")
					}
				} else if r.Context().Value(callerContextKey{}) != true {
					t.Fatal("control lost caller context")
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				version, service, host := "2010-05-08", "iam", "127.0.0.1:1"
				if expected.action == "GetCallerIdentity" {
					version, service, host = "2011-06-15", "sts", "127.0.0.1:2"
				}
				want := url.Values{"Action": {expected.action}, "Version": {version}}
				for key, values := range expected.params {
					want[key] = values
				}
				token := ""
				if expected.signer == firstKey {
					token = "synthetic-session-token"
				}
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+expected.signer+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatalf("request %d differs from independent role-array oracle", at)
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
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/", Region: "us-east-1"}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					token := ""
					if key == firstKey {
						token = "synthetic-session-token"
					}
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			issued := aws.Credentials{AccessKeyID: firstKey, SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			identity := sts.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return issued, nil })}, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			passed := checkRoleArrayAuthorization(ctx, sdk(rootKey), sdk(firstKey), identity, client, aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: "synthetic-only-secret"}, issued, bundle, roles, original, sessionName)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong role-array decision result, bound or restoration")
			}
		})
	}
}

func TestRoleArrayAuthorizationPreflightGuards(t *testing.T) {
	for _, mode := range []string{"missing-client", "missing-admin", "missing-session", "missing-identity", "missing-account", "missing-session-name", "same-signer", "missing-token", "bootstrap-token", "missing-bootstrap-key", "missing-bootstrap-secret", "missing-issued-key", "missing-issued-secret", "missing-role", "empty-role-name", "duplicate-role", "case-fold-role", "absent-name-collision", "missing-role-id", "missing-role-date", "foreign-role-arn", "invalid-trust", "unsupported-role", "invalid-duration", "missing-policy", "wrong-first-name", "wrong-second-name", "invalid-original", "invalid-second", "model-overflow", "no-quota-room"} {
		t.Run(mode, func(t *testing.T) {
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			known := func(name, id string) types.Role {
				return types.Role{RoleName: aws.String(name), RoleId: aws.String(id), Arn: aws.String("arn:aws:iam::123456789012:role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::123456789012:root"}}}`)), MaxSessionDuration: aws.Int32(3600)}
			}
			roles := []types.Role{known("fixture-other", "id-other"), known("fixture-reader", "id-reader")}
			canonical := func(arn string) string {
				return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"` + arn + `"}}`
			}
			read := canonical(*roles[1].Arn)
			original := []knownPolicy{{"read", read}, {"second", read + "\n\n"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
			sessionName := "retained"
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid array preflight reached transport")
				return nil, context.Canceled
			})}
			config := aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return bootstrap, nil })}
			admin := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			config.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return issued, nil })
			session := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			identity := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			switch mode {
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "missing-identity":
				identity = nil
			case "missing-account":
				bundle.Account = ""
			case "missing-session-name":
				sessionName = ""
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "bootstrap-token":
				bootstrap.SessionToken = "unexpected"
			case "missing-bootstrap-key":
				bootstrap.AccessKeyID = ""
			case "missing-bootstrap-secret":
				bootstrap.SecretAccessKey = ""
			case "missing-issued-key":
				issued.AccessKeyID = ""
			case "missing-issued-secret":
				issued.SecretAccessKey = ""
			case "missing-role":
				roles = roles[:1]
			case "empty-role-name":
				roles[0].RoleName = nil
			case "duplicate-role":
				roles[0] = roles[1]
			case "case-fold-role":
				roles[0].RoleName = aws.String("FIXTURE-READER")
			case "absent-name-collision":
				roles[0] = known("array-absent", "id-other")
			case "missing-role-id":
				roles[1].RoleId = nil
			case "missing-role-date":
				roles[0].CreateDate = nil
			case "foreign-role-arn":
				roles[0].Arn = aws.String("arn:aws:iam::999999999999:role/fixture-other")
			case "invalid-trust":
				roles[0].AssumeRolePolicyDocument = aws.String("%invalid")
			case "unsupported-role":
				roles[0].RoleLastUsed = &types.RoleLastUsed{Region: aws.String("us-east-1")}
			case "invalid-duration":
				roles[0].MaxSessionDuration = aws.Int32(1000)
			case "missing-policy":
				original = original[:1]
			case "wrong-first-name":
				original[0].name = "other"
			case "wrong-second-name":
				original[1].name = "other"
			case "invalid-original":
				original[0].text = "null"
			case "invalid-second":
				original[1].text = "{bad}"
			case "model-overflow":
				original[1].text = strings.Repeat(" ", 131073) + read
			case "no-quota-room":
				roles[1].Path = aws.String("/" + strings.Repeat("x", 2600) + "/")
				roles[1].Arn = aws.String("arn:aws:iam::123456789012:role" + *roles[1].Path + *roles[1].RoleName)
				read = canonical(*roles[1].Arn)
				original = []knownPolicy{{"read", read}, {"second", read}}
			}
			if checkRoleArrayAuthorization(context.Background(), admin, session, identity, client, bootstrap, issued, bundle, roles, original, sessionName) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}
