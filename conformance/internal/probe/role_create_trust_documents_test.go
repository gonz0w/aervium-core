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

func TestCreateRoleTrustLifecycleSDKSequenceAndCleanup(t *testing.T) {
	testCreateRoleTrustDocuments(t, false)
}
func TestCreateRoleTrustRejectionsWireAndCleanup(t *testing.T) { testCreateRoleTrustDocuments(t, true) }

func testCreateRoleTrustDocuments(t *testing.T, raw bool) {
	const account, role, other, name, id = "123456789012", "fixture-reader", "fixture-other", "_trust-document", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		body := fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration)
		if v.Description != nil {
			body += "<Description>" + *v.Description + "</Description>"
		}
		return body
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	original := []knownPolicy{{"read", read}, {"second", second}}
	// Separate document construction: no production generator or sorting is used.
	latin := "\t\r\n " + `{"Id":" ~` + string([]rune{0x7f, 0x80, 0xe9, 0xff}) + `<>&",` + trust[1:] + "\r\n\t"
	escaped := `{"Id":"\u0100\ud83d\ude00",` + trust[1:]
	valid := []string{latin, escaped, strings.Repeat(" ", 131072-len(latin)+3) + latin}
	if len(valid[2]) != 131075 {
		t.Fatal("wrong independent character/byte maximum")
	}
	withID := func(id string) string { return `{"Id":"` + id + `",` + trust[1:] }
	invalid := []string{"0", "\v" + trust, "\x1f" + trust, "\x00" + trust, withID("Ā"), withID("😀"), strings.Repeat(" ", 131073-len(trust)) + trust}
	extras := make([]types.Role, 3)
	for i, text := range valid {
		extras[i] = types.Role{RoleName: aws.String(name), RoleId: aws.String("id-created-" + strconv.Itoa(i)), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(text)), MaxSessionDuration: aws.Int32(3600)}
	}
	response := func(action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace("iam") + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	listRoles := func(want ...types.Role) step {
		body := "<Roles>"
		for _, v := range want {
			body += "<member>" + roleXML(v) + "</member>"
		}
		return step{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", body+"</Roles><IsTruncated>false</IsTruncated>")}
	}
	get := func(v types.Role) step {
		return step{"ADMIN", "GetRole", url.Values{"RoleName": {*v.RoleName}}, 200, response("GetRole", "<Role>"+roleXML(v)+"</Role>")}
	}
	absent := func(action string) step {
		return step{"ADMIN", action, url.Values{"RoleName": {name}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	remove := step{"ADMIN", "DeleteRole", url.Values{"RoleName": {name}}, 200, response("DeleteRole", "")}
	empty := func(target string) step {
		return step{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {target}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	state := []step{
		listRoles(roles...),
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("ListRolePolicies", "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"second"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(second)+"</PolicyDocument>")},
		empty(other),
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	plan := append([]step(nil), state...)
	plan = append(plan, absent("GetRole"))
	if raw {
		for _, text := range invalid {
			for _, caller := range []string{"ADMIN", "SESSION"} {
				code, status := "MalformedPolicyDocument", 400
				if caller == "SESSION" {
					code, status = "AccessDenied", 403
				}
				plan = append(plan, step{caller, "CreateRole", url.Values{"RoleName": {name}, "AssumeRolePolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)}, absent("GetRole"))
				plan = append(plan, state...)
			}
		}
	} else {
		for i, text := range valid {
			plan = append(plan, step{"ADMIN", "CreateRole", url.Values{"RoleName": {name}, "AssumeRolePolicyDocument": {text}}, 200, response("CreateRole", "<Role>"+roleXML(extras[i])+"</Role>")}, get(extras[i]), empty(name), listRoles(extras[i], roles[0], roles[1]))
			plan = append(plan, state[1:]...)
			plan = append(plan, remove, absent("GetRole"))
			plan = append(plan, state...)
		}
	}
	cleanup := []step{absent("DeleteRole"), absent("GetRole")}
	cleanup = append(cleanup, state...)
	normalEnd := len(plan)
	plan = append(plan, cleanup...)
	bound := 66
	if raw {
		bound = 127
	}
	if len(plan) != bound {
		t.Fatal("wrong independent request bound")
	}
	type scenario struct {
		name                          string
		at, status                    int
		body, header                  string
		lost, cancel, committed, pass bool
	}
	scenarios := []scenario{
		{name: "valid", at: -1, pass: true},
		{name: "preexisting", at: 6, status: 200, body: get(extras[0]).body},
		{name: "lost-committed-create", at: 7, lost: true, committed: true},
		{name: "wrong-absence-status", at: 6, status: 400, body: plan[6].body},
		{name: "wrong-absence-code", at: 6, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
		{name: "wrong-absence-metadata", at: 6, status: 404, body: plan[6].body, header: "invalid-header"},
	}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 7 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if v.status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if v.action == "GetRole" && v.status == 404 && at >= 7 {
			scenarios = append(scenarios, scenario{name: "allocated-or-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(extras[0]).body, committed: at < normalEnd})
		}
		if v.action == "CreateRole" && raw {
			scenarios = append(scenarios,
				scenario{name: "accepted-input-" + strconv.Itoa(at), at: at, status: 200, body: response("CreateRole", "<Role>"+roleXML(extras[0])+"</Role>"), committed: true},
				scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: v.status, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
				scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 409, body: v.body},
				scenario{name: "wrong-namespace-" + strconv.Itoa(at), at: at, status: v.status, body: strings.Replace(v.body, queryNamespace("iam"), queryNamespace("sts"), 1)},
				scenario{name: "uncorrelated-id-" + strconv.Itoa(at), at: at, status: v.status, body: v.body, header: "fedcba9876543210fedcba9876543210"},
				scenario{name: "missing-message-" + strconv.Itoa(at), at: at, status: v.status, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "", 1)})
		}
		if v.status != 200 {
			continue
		}
		if v.action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(v.body, change[0], change[1], 1)
				if body != v.body {
					scenarios = append(scenarios, scenario{name: "policy-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if v.action == "GetRolePolicy" {
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "policy-text-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListRoles" {
			for field, change := range [][2]string{{"</Roles>", "<member>" + roleXML(extras[0]) + "</member></Roles>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				scenarios = append(scenarios, scenario{name: "role-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListRoles" || v.action == "GetRole" || v.action == "CreateRole" {
			for field, change := range [][2]string{
				{"<RoleName>", "<RoleName>changed-"}, {"<RoleId>", "<RoleId>"},
				{"<Arn>", "<Arn>changed-"}, {"<Path>/", "<Path>/changed/"},
				{date.Format(time.RFC3339), "0001-01-01T00:00:00Z"},
				{"<AssumeRolePolicyDocument>", "<AssumeRolePolicyDocument>changed-"},
				{"<MaxSessionDuration>", "<MaxSessionDuration>1"},
				{"</MaxSessionDuration>", "</MaxSessionDuration><RoleLastUsed><Region>unexpected</Region></RoleLastUsed>"},
			} {
				if field == 1 {
					if v.action == "CreateRole" {
						change = [2]string{*extras[(at-7)/17].RoleId, "id-reader"}
					} else {
						change = [2]string{"<RoleId>", "<RoleId>changed-"}
					}
				}
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
			description := "</MaxSessionDuration><Description>unexpected</Description>"
			if strings.Contains(v.body, "<Description>") {
				body := strings.Replace(v.body, "<Description>", "<Description>changed-", 1)
				scenarios = append(scenarios, scenario{name: "description-" + strconv.Itoa(at), at: at, status: 200, body: body})
			} else {
				scenarios = append(scenarios, scenario{name: "default-description-" + strconv.Itoa(at), at: at, status: 200, body: strings.Replace(v.body, "</MaxSessionDuration>", description, 1)})
			}
		}
	}
	if !raw {
		for _, at := range []int{24, 41} {
			scenarios = append(scenarios, scenario{name: "reused-created-id-" + strconv.Itoa(at), at: at, status: 200, body: strings.Replace(plan[at].body, *extras[(at-7)/17].RoleId, *extras[0].RoleId, 1)})
		}
	}
	for _, at := range []int{normalEnd, normalEnd + 1} {
		scenarios = append(scenarios, scenario{name: "cleanup-denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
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
				} else if tc.at >= normalEnd+2 {
					steps = steps[:tc.at+1]
				}
				if tc.committed {
					steps[finalStart] = remove
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded trust-document request")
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
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != "127.0.0.1:1" || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/iam/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatalf("request %d differs from independent trust-document oracle", at)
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
			passed := false
			if raw {
				passed = checkCreateRoleTrustRejections(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}, aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}, Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", Region: "us-east-1"}, roles, original, trust)
			} else {
				passed = checkCreateRoleTrustLifecycle(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), account, roles, original, trust)
			}
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong trust-document result, request bound or restoration")
			}
		})
	}
}

func TestCreateRoleTrustPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-client", "missing-admin", "missing-session", "missing-role", "missing-policy", "unordered-policies", "owned-name", "bad-encoded-trust", "mismatched-trust", "invalid-json", "existing-id", "over-limit-original", "nonobject", "escaped-limit-original", "near-limit-original", "invalid-utf8"} {
		t.Run(mode, func(t *testing.T) {
			trust := trustPolicy("arn:aws:iam::123456789012:user/issuer")
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader"), AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust))}}
			original := []knownPolicy{{"read", "synthetic-read"}, {"second", "synthetic-second"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid setup reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := func(key, token string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			admin, session := sdk("ADMIN", ""), sdk("SESSION", issued.SessionToken)
			switch mode {
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "missing-role":
				roles = roles[:1]
			case "missing-policy":
				original = original[:1]
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			case "owned-name":
				roles[0].RoleName = aws.String("_TRUST-DOCUMENT")
			case "bad-encoded-trust":
				roles[1].AssumeRolePolicyDocument = aws.String("%no")
			case "mismatched-trust":
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trust + "\n"))
			default:
				switch mode {
				case "invalid-json":
					trust = "not-json"
				case "existing-id":
					trust = `{"Id":"original",` + trust[1:]
				case "over-limit-original":
					trust = `{"Pad":"` + strings.Repeat("x", 131073) + `"}`
				case "nonobject":
					trust = "null"
				case "escaped-limit-original":
					trust = `{"Pad":"` + strings.Repeat("x", 131047-len(`{"Pad":""}`)) + `"}`
				case "near-limit-original":
					trust = `{"Pad":"` + strings.Repeat("x", 131072-len(`{"Pad":""}`)) + `"}`
				case "invalid-utf8":
					trust = "{\xff}"
				}
				// Keep the independent source trust equal so this specifically exercises
				// generator preflight, rather than failing the source-copy guard first.
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trust))
			}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			if checkCreateRoleTrustDocuments(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) || checkCreateRoleTrustRejections(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) {
				t.Fatal("invalid trust creation setup passed")
			}
		})
	}
}

func TestCreateTrustQuotaSDKSequenceAndCleanup(t *testing.T) {
	const account, role, other, name, id = "123456789012", "fixture-reader", "fixture-other", "_trust-document", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		body := fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration)
		if v.Description != nil {
			body += "<Description>" + *v.Description + "</Description>"
		}
		return body
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	original := []knownPolicy{{"read", read}, {"second", second}}
	// Independent compact ASCII original and literal Latin-1 quota metadata.
	padding := 2048 - len(trust) - 8
	withID := func(n int) string { return `{"Id":"` + strings.Repeat("é", n) + `",` + trust[1:] }
	near, at, over := withID(padding-1), withID(padding), withID(padding+1)
	valid := []string{near, at, "\t\r\n " + at + "\n\t "}
	if padding < 1 || len(at) <= 2048 {
		t.Fatal("bad independent quota character/byte fixture")
	}
	extras := make([]types.Role, 3)
	for i, text := range valid {
		extras[i] = types.Role{RoleName: aws.String(name), RoleId: aws.String("id-created-" + strconv.Itoa(i)), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(text)), MaxSessionDuration: aws.Int32(3600)}
	}
	response := func(action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace("iam") + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	listRoles := func(want ...types.Role) step {
		body := "<Roles>"
		for _, v := range want {
			body += "<member>" + roleXML(v) + "</member>"
		}
		return step{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", body+"</Roles><IsTruncated>false</IsTruncated>")}
	}
	get := func(v types.Role) step {
		return step{"ADMIN", "GetRole", url.Values{"RoleName": {*v.RoleName}}, 200, response("GetRole", "<Role>"+roleXML(v)+"</Role>")}
	}
	absent := func(action string) step {
		return step{"ADMIN", action, url.Values{"RoleName": {name}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	remove := step{"ADMIN", "DeleteRole", url.Values{"RoleName": {name}}, 200, response("DeleteRole", "")}
	empty := func(target string) step {
		return step{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {target}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	state := []step{
		listRoles(roles...),
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("ListRolePolicies", "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"second"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(second)+"</PolicyDocument>")},
		empty(other),
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	plan := append([]step(nil), state...)
	plan = append(plan, absent("GetRole"))
	snapshots := map[int][]types.Role{0: roles, 5: roles[1:]}
	appendOriginal := func() {
		snapshots[len(plan)] = roles
		snapshots[len(plan)+5] = roles[1:]
		plan = append(plan, state...)
	}
	appendPresent := func(created types.Role) {
		snapshots[len(plan)] = []types.Role{created}
		snapshots[len(plan)+2] = []types.Role{created, roles[0], roles[1]}
		snapshots[len(plan)+7] = roles[1:]
		plan = append(plan, get(created), empty(name), listRoles(created, roles[0], roles[1]))
		plan = append(plan, state[1:]...)
	}
	reject := func(caller, code string, status int, created *types.Role) {
		plan = append(plan, step{caller, "CreateRole", url.Values{"RoleName": {name}, "AssumeRolePolicyDocument": {over}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
		if created == nil {
			plan = append(plan, absent("GetRole"))
			appendOriginal()
		} else {
			appendPresent(*created)
		}
	}
	reject("ADMIN", "LimitExceeded", 409, nil)
	reject("SESSION", "AccessDenied", 403, nil)
	for i, text := range valid {
		snapshots[len(plan)] = []types.Role{extras[i]}
		plan = append(plan, step{"ADMIN", "CreateRole", url.Values{"RoleName": {name}, "AssumeRolePolicyDocument": {text}}, 200, response("CreateRole", "<Role>"+roleXML(extras[i])+"</Role>")})
		appendPresent(extras[i])
		if i == 1 {
			reject("ADMIN", "EntityAlreadyExists", 409, &extras[i])
			reject("SESSION", "AccessDenied", 403, &extras[i])
		}
		plan = append(plan, remove, absent("GetRole"))
		appendOriginal()
	}
	cleanup := append([]step{absent("DeleteRole"), absent("GetRole")}, state...)
	normalEnd := len(plan)
	plan = append(plan, cleanup...)
	snapshots[normalEnd+2] = roles
	snapshots[normalEnd+7] = roles[1:]
	if normalEnd != 92 || len(plan) != 100 {
		t.Fatal("wrong independent quota request bound")
	}
	type scenario struct {
		name                          string
		at, status                    int
		body, header                  string
		lost, cancel, committed, pass bool
	}
	scenarios := []scenario{
		{name: "valid", at: -1, pass: true},
		{name: "preexisting", at: 6, status: 200, body: get(extras[0]).body},
		{name: "lost-committed-create", at: 23, lost: true, committed: true},
		{name: "wrong-absence-status", at: 6, status: 400, body: plan[6].body},
		{name: "wrong-absence-code", at: 6, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
		{name: "wrong-absence-metadata", at: 6, status: 404, body: plan[6].body, header: "invalid-header"},
	}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 7 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if v.status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if v.action == "GetRole" && v.status == 404 && at >= 7 {
			scenarios = append(scenarios, scenario{name: "allocated-or-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(extras[0]).body, committed: at < normalEnd})
		}
		if v.action == "CreateRole" && v.status != 200 {
			scenarios = append(scenarios,
				scenario{name: "accepted-input-" + strconv.Itoa(at), at: at, status: 200, body: response("CreateRole", "<Role>"+roleXML(extras[0])+"</Role>"), committed: true},
				scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: v.status, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
				scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 400, body: v.body},
				scenario{name: "wrong-namespace-" + strconv.Itoa(at), at: at, status: v.status, body: strings.Replace(v.body, queryNamespace("iam"), queryNamespace("sts"), 1)},
				scenario{name: "uncorrelated-id-" + strconv.Itoa(at), at: at, status: v.status, body: v.body, header: "fedcba9876543210fedcba9876543210"},
				scenario{name: "missing-message-" + strconv.Itoa(at), at: at, status: v.status, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "", 1)})
		}
		if v.status != 200 {
			continue
		}
		if v.action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(v.body, change[0], change[1], 1)
				if body != v.body {
					scenarios = append(scenarios, scenario{name: "policy-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if v.action == "GetRolePolicy" {
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "policy-text-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListRoles" {
			for field, change := range [][2]string{{"</Roles>", "<member>" + roleXML(extras[0]) + "</member></Roles>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				scenarios = append(scenarios, scenario{name: "role-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		for index, known := range snapshots[at] {
			for field, change := range [][2]string{
				{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"},
				{"<Path>" + *known.Path + "</Path>", "<Path>/changed/</Path>"},
				{date.Format(time.RFC3339), "0001-01-01T00:00:00Z"},
				{*known.AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))},
				{"<MaxSessionDuration>" + strconv.Itoa(int(*known.MaxSessionDuration)) + "</MaxSessionDuration>", "<MaxSessionDuration>1000</MaxSessionDuration>"},
				{"</MaxSessionDuration>", "</MaxSessionDuration><RoleLastUsed><Region>unexpected</Region></RoleLastUsed>"},
			} {
				if field == 1 && v.action == "CreateRole" {
					change[1] = "id-reader"
				}
				body := strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
			}
			body := strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), "</MaxSessionDuration>", "</MaxSessionDuration><Description>unexpected</Description>", 1), 1)
			if known.Description != nil {
				body = strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), "<Description>", "<Description>changed-", 1), 1)
			}
			scenarios = append(scenarios, scenario{name: "role-description-" + strconv.Itoa(at) + "-" + strconv.Itoa(index), at: at, status: 200, body: body})
		}
	}
	for _, at := range []int{40, 75} {
		known := snapshots[at][0]
		scenarios = append(scenarios, scenario{name: "reused-created-id-" + strconv.Itoa(at), at: at, status: 200, body: strings.Replace(plan[at].body, *known.RoleId, *extras[0].RoleId, 1)})
	}

	for _, at := range []int{normalEnd, normalEnd + 1} {
		scenarios = append(scenarios, scenario{name: "cleanup-denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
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
				} else if tc.at >= normalEnd+2 {
					steps = steps[:tc.at+1]
				}
				if tc.committed {
					steps[finalStart] = remove
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded trust-document request")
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
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != "127.0.0.1:1" || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/iam/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatalf("request %d differs from independent trust-document oracle", at)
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
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			passed := checkCreateTrustQuota(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}, aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}, Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", Region: "us-east-1"}, roles, original, trust)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong trust-document result, request bound or restoration")
			}
		})
	}
}

func TestCreateTrustQuotaPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-admin-key", "missing-admin-secret", "missing-session-key", "missing-session-secret", "missing-client", "missing-admin", "missing-session", "missing-role", "empty-role", "duplicate-role", "missing-policy", "empty-policy", "unordered-policies", "absent-name-collision", "bad-encoded-trust", "mismatched-trust", "invalid-json", "nonobject", "existing-id", "invalid-utf8", "above-range", "leading-whitespace", "quota-room", "model-room", "missing-account"} {
		t.Run(mode, func(t *testing.T) {
			trust := trustPolicy("arn:aws:iam::123456789012:user/issuer")
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader"), AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust))}}
			original := []knownPolicy{{"read", "synthetic-read"}, {"second", "synthetic-second"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid quota setup reached transport")
				return nil, context.Canceled
			})}
			sdk := func(credentials aws.Credentials) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			admin, session := sdk(bootstrap), sdk(issued)
			switch mode {
			case "missing-account":
				// Account guard is applied to the independently supplied bundle below.
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "missing-admin-key":
				bootstrap.AccessKeyID = ""
			case "missing-admin-secret":
				bootstrap.SecretAccessKey = ""
			case "missing-session-key":
				issued.AccessKeyID = ""
			case "missing-session-secret":
				issued.SecretAccessKey = ""
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "missing-role":
				roles = roles[:1]
			case "empty-role":
				roles[1].RoleName = aws.String("")
			case "duplicate-role":
				roles[0].RoleName = aws.String("FIXTURE-READER")
			case "missing-policy":
				original = original[:1]
			case "empty-policy":
				original[0].name = ""
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			case "absent-name-collision":
				roles[0].RoleName = aws.String("_TRUST-DOCUMENT")
			case "bad-encoded-trust":
				roles[1].AssumeRolePolicyDocument = aws.String("%no")
			case "mismatched-trust":
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trust + "\n"))
			default:
				switch mode {
				case "invalid-json":
					trust = "not-json"
				case "nonobject":
					trust = "null"
				case "existing-id":
					trust = `{"Id":"original",` + trust[1:]
				case "invalid-utf8":
					trust = "{\xff}"
				case "above-range":
					trust = `{"Pad":"☃",` + trust[1:]
				case "leading-whitespace":
					trust = " " + trust
				case "quota-room":
					trust = `{"Pad":"` + strings.Repeat("x", 2040-len(`{"Pad":""}`)) + `"}`
				case "model-room":
					trust = "{" + strings.Repeat(" ", 131072-len(trust)) + trust[1:]
				}
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trust))
			}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			if mode == "missing-account" {
				bundle.Account = ""
			}
			if checkCreateTrustQuota(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) {
				t.Fatal("invalid quota preflight passed")
			}
		})
	}
}

func TestCreateTrustGrammarSDKSequenceAndCleanup(t *testing.T) {
	const account, role, other, name, id = "123456789012", "fixture-reader", "fixture-other", "_trust-document", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		body := fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration)
		if v.Description != nil {
			body += "<Description>" + *v.Description + "</Description>"
		}
		return body
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	original := []knownPolicy{{"read", read}, {"second", second}}
	// Independent literal forms keep the known direct principal or restrict it.
	principal := "arn:aws:iam::" + account + ":user/issuer"
	entry := `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + principal + `"}}`
	conditional := `{"Version":"2012-10-17","Statement":{"Condition":{"StringEquals":{"sts:ExternalId":["grammar-one","grammar-two"]}},"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + principal + `"}}}`
	space := "\t\r\n " + conditional + "\n\t "
	valid := []string{
		`{"Id":"grammar","Version":"2012-10-17","Statement":{"Sid":"one","Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + principal + `"}}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":["` + principal + `","` + principal + `"]}}}`,
		`{"Version":"2012-10-17","Statement":[` + entry + `,` + entry + `]}`, conditional, space}
	invalid := []string{
		`{"Version":"2012-10-17","Statement":[]}`,
		`{"Unknown":true,"Version":"2012-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Version":"2012-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + principal + `"}}}`,
		`{"Version":"2012-10-17","Statement":{"Resource":"*","Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + principal + `"}}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","NotPrincipal":{"AWS":"` + principal + `"}}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:*","Principal":{"AWS":"` + principal + `"}}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["sts:AssumeRole",null],"Principal":{"AWS":"` + principal + `"}}}`,
	}
	// Principal-object inventory is explicit; none is taken from a server response.
	for _, raw := range []string{`{"AWS":[]}`, `{"AWS":["` + principal + `",null]}`, `{"AWS":"*"}`, `{"Service":"ec2.amazonaws.com"}`, `{"Federated":"accounts.google.com"}`, `{"AWS":"arn:aws:iam::999999999999:root"}`, `{"AWS":"` + *roles[1].Arn + `"}`, `{"AWS":"arn:aws:sts::` + account + `:assumed-role/` + role + `/grammar"}`} {
		invalid = append(invalid, `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":`+raw+`}}`)
	}
	for _, raw := range []string{`{"StringLike":{"sts:ExternalId":["grammar-one","grammar-two"]}}`, `{"StringEquals":{"aws:PrincipalArn":["grammar-one","grammar-two"]}}`, `{}`, `{"StringEquals":{"sts:ExternalId":["grammar-one",null]}}`, `{"StringEquals":{"sts:ExternalId":42}}`, `{"StringEquals":{"sts:ExternalId":"bad space"}}`, `{"StringEquals":{"sts:ExternalId":"a"}}`} {
		invalid = append(invalid, `{"Version":"2012-10-17","Statement":{"Condition":`+raw+`,"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+principal+`"}}}`)
	}
	invalid = append(invalid,
		`{"Version":"2012-10-17","Statement":{"Effect":"allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+principal+`"}}}`,
		`{"Version":"2008-10-17","Statement":`+entry+`}`,
		`{"Version":"2012-10-17","Statement":{"Sid":null,"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+principal+`"}}}`,
		`{"Id":null,"Version":"2012-10-17","Statement":`+entry+`}`)
	if len(valid) != 5 || len(invalid) != 27 {
		t.Fatal("wrong independent trust grammar inventory")
	}
	for _, text := range append(append([]string(nil), valid...), invalid...) {
		if len(text) >= 2048 {
			t.Fatal("grammar fixture overlaps trust quota")
		}
	}
	extras := make([]types.Role, 5)
	for i, text := range valid {
		extras[i] = types.Role{RoleName: aws.String(name), RoleId: aws.String("id-created-" + strconv.Itoa(i)), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(text)), MaxSessionDuration: aws.Int32(3600)}
	}
	response := func(action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace("iam") + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	listRoles := func(want ...types.Role) step {
		body := "<Roles>"
		for _, v := range want {
			body += "<member>" + roleXML(v) + "</member>"
		}
		return step{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", body+"</Roles><IsTruncated>false</IsTruncated>")}
	}
	get := func(v types.Role) step {
		return step{"ADMIN", "GetRole", url.Values{"RoleName": {*v.RoleName}}, 200, response("GetRole", "<Role>"+roleXML(v)+"</Role>")}
	}
	absent := func(action string) step {
		return step{"ADMIN", action, url.Values{"RoleName": {name}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	remove := step{"ADMIN", "DeleteRole", url.Values{"RoleName": {name}}, 200, response("DeleteRole", "")}
	empty := func(target string) step {
		return step{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {target}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	state := []step{
		listRoles(roles...),
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("ListRolePolicies", "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"second"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(second)+"</PolicyDocument>")},
		empty(other),
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	plan := append([]step(nil), state...)
	plan = append(plan, absent("GetRole"))
	snapshots := map[int][]types.Role{0: roles, 5: roles[1:]}
	appendOriginal := func() {
		snapshots[len(plan)] = roles
		snapshots[len(plan)+5] = roles[1:]
		plan = append(plan, state...)
	}
	appendPresent := func(created types.Role) {
		snapshots[len(plan)] = []types.Role{created}
		snapshots[len(plan)+2] = []types.Role{created, roles[0], roles[1]}
		snapshots[len(plan)+7] = roles[1:]
		plan = append(plan, get(created), empty(name), listRoles(created, roles[0], roles[1]))
		plan = append(plan, state[1:]...)
	}
	for _, text := range invalid {
		for _, caller := range []string{"ADMIN", "SESSION"} {
			code, status := "MalformedPolicyDocument", 400
			if caller == "SESSION" {
				code, status = "AccessDenied", 403
			}
			plan = append(plan, step{caller, "CreateRole", url.Values{"RoleName": {name}, "AssumeRolePolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
			plan = append(plan, absent("GetRole"))
			appendOriginal()
		}
	}
	createIndices := []int{}
	for i, text := range valid {
		createIndices = append(createIndices, len(plan))
		snapshots[len(plan)] = []types.Role{extras[i]}
		plan = append(plan, step{"ADMIN", "CreateRole", url.Values{"RoleName": {name}, "AssumeRolePolicyDocument": {text}}, 200, response("CreateRole", "<Role>"+roleXML(extras[i])+"</Role>")})
		appendPresent(extras[i])
		plan = append(plan, remove, absent("GetRole"))
		appendOriginal()
	}
	cleanup := append([]step{absent("DeleteRole"), absent("GetRole")}, state...)
	normalEnd := len(plan)
	plan = append(plan, cleanup...)
	snapshots[normalEnd+2] = roles
	snapshots[normalEnd+7] = roles[1:]
	if normalEnd != 524 || len(plan) != 532 {
		t.Fatal("wrong independent creation grammar request bound")
	}
	type scenario struct {
		name                          string
		at, status                    int
		body, header                  string
		lost, cancel, committed, pass bool
	}
	scenarios := []scenario{
		{name: "valid", at: -1, pass: true},
		{name: "preexisting", at: 6, status: 200, body: get(extras[0]).body},
		{name: "lost-committed-create", at: createIndices[0], lost: true, committed: true},
		{name: "lost-committed-final-create", at: createIndices[4], lost: true, committed: true},
		{name: "wrong-absence-status", at: 6, status: 400, body: plan[6].body},
		{name: "wrong-absence-code", at: 6, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
		{name: "wrong-absence-metadata", at: 6, status: 404, body: plan[6].body, header: "invalid-header"},
	}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 7 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if v.status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if v.action == "GetRole" && v.status == 404 && at >= 7 {
			scenarios = append(scenarios, scenario{name: "allocated-or-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(extras[0]).body, committed: at < normalEnd})
		}
		if v.action == "CreateRole" && v.status != 200 {
			scenarios = append(scenarios,
				scenario{name: "accepted-input-" + strconv.Itoa(at), at: at, status: 200, body: response("CreateRole", "<Role>"+roleXML(extras[0])+"</Role>"), committed: true},
				scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: v.status, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
				scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 500, body: v.body},
				scenario{name: "wrong-namespace-" + strconv.Itoa(at), at: at, status: v.status, body: strings.Replace(v.body, queryNamespace("iam"), queryNamespace("sts"), 1)},
				scenario{name: "uncorrelated-id-" + strconv.Itoa(at), at: at, status: v.status, body: v.body, header: "fedcba9876543210fedcba9876543210"},
				scenario{name: "missing-message-" + strconv.Itoa(at), at: at, status: v.status, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "", 1)})
		}
		if v.status != 200 {
			continue
		}
		if v.action == "ListRolePolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(v.body, change[0], change[1], 1)
				if body != v.body {
					scenarios = append(scenarios, scenario{name: "policy-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if v.action == "GetRolePolicy" {
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "policy-text-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListRoles" {
			for field, change := range [][2]string{{"</Roles>", "<member>" + roleXML(extras[0]) + "</member></Roles>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				scenarios = append(scenarios, scenario{name: "role-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		for index, known := range snapshots[at] {
			for field, change := range [][2]string{
				{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"},
				{"<Path>" + *known.Path + "</Path>", "<Path>/changed/</Path>"},
				{date.Format(time.RFC3339), "0001-01-01T00:00:00Z"},
				{*known.AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))},
				{"<MaxSessionDuration>" + strconv.Itoa(int(*known.MaxSessionDuration)) + "</MaxSessionDuration>", "<MaxSessionDuration>1000</MaxSessionDuration>"},
				{"</MaxSessionDuration>", "</MaxSessionDuration><RoleLastUsed><Region>unexpected</Region></RoleLastUsed>"},
			} {
				if field == 1 && v.action == "CreateRole" {
					change[1] = "id-reader"
				}
				body := strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
			}
			body := strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), "</MaxSessionDuration>", "</MaxSessionDuration><Description>unexpected</Description>", 1), 1)
			if known.Description != nil {
				body = strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), "<Description>", "<Description>changed-", 1), 1)
			}
			scenarios = append(scenarios, scenario{name: "role-description-" + strconv.Itoa(at) + "-" + strconv.Itoa(index), at: at, status: 200, body: body})
		}
	}
	for _, at := range createIndices[1:] {
		known := snapshots[at][0]
		scenarios = append(scenarios, scenario{name: "reused-created-id-" + strconv.Itoa(at), at: at, status: 200, body: strings.Replace(plan[at].body, *known.RoleId, *extras[0].RoleId, 1)})
	}

	for _, at := range []int{normalEnd, normalEnd + 1} {
		scenarios = append(scenarios, scenario{name: "cleanup-denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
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
				} else if tc.at >= normalEnd+2 {
					steps = steps[:tc.at+1]
				}
				if tc.committed {
					steps[finalStart] = remove
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded trust-document request")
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
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != "127.0.0.1:1" || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/iam/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatalf("request %d differs from independent trust-document oracle", at)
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
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			passed := checkCreateTrustGrammar(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}, aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}, Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", Region: "us-east-1"}, roles, original, trust)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong creation grammar result, request bound or restoration")
			}
		})
	}
}

func TestCreateTrustGrammarPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-admin-key", "missing-admin-secret", "missing-session-key", "missing-session-secret", "missing-client", "missing-admin", "missing-session", "missing-role", "empty-role", "duplicate-role", "missing-policy", "empty-policy", "unordered-policies", "absent-name-collision", "bad-encoded-trust", "mismatched-trust", "invalid-json", "nonobject", "existing-id", "invalid-utf8", "above-range", "leading-whitespace", "quota-room", "model-room", "root-grant", "foreign-user", "conditional-original", "wrong-action", "empty-principal", "missing-role-arn", "foreign-role-arn", "missing-account", "empty-second-policy"} {
		t.Run(mode, func(t *testing.T) {
			trust := trustPolicy("arn:aws:iam::123456789012:user/issuer")
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader"), Arn: aws.String("arn:aws:iam::123456789012:role/fixture-reader"), AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust))}}
			original := []knownPolicy{{"read", "synthetic-read"}, {"second", "synthetic-second"}}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid grammar setup reached transport")
				return nil, context.Canceled
			})}
			sdk := func(credentials aws.Credentials) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			admin, session := sdk(bootstrap), sdk(issued)
			switch mode {
			case "missing-account":
			case "empty-second-policy":
				original[1].name = ""
			case "missing-role-arn":
				roles[1].Arn = nil
			case "foreign-role-arn":
				roles[1].Arn = aws.String("arn:aws:iam::999999999999:role/fixture-reader")
			case "same-signer":
				issued.AccessKeyID = bootstrap.AccessKeyID
			case "missing-token":
				issued.SessionToken = ""
			case "missing-admin-key":
				bootstrap.AccessKeyID = ""
			case "missing-admin-secret":
				bootstrap.SecretAccessKey = ""
			case "missing-session-key":
				issued.AccessKeyID = ""
			case "missing-session-secret":
				issued.SecretAccessKey = ""
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "missing-role":
				roles = roles[:1]
			case "empty-role":
				roles[1].RoleName = aws.String("")
			case "duplicate-role":
				roles[0].RoleName = aws.String("FIXTURE-READER")
			case "missing-policy":
				original = original[:1]
			case "empty-policy":
				original[0].name = ""
			case "unordered-policies":
				original[0], original[1] = original[1], original[0]
			case "absent-name-collision":
				roles[0].RoleName = aws.String("_TRUST-DOCUMENT")
			case "bad-encoded-trust":
				roles[1].AssumeRolePolicyDocument = aws.String("%no")
			case "mismatched-trust":
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trust + "\n"))
			default:
				switch mode {
				case "invalid-json":
					trust = "not-json"
				case "nonobject":
					trust = "null"
				case "existing-id":
					trust = `{"Id":"original",` + trust[1:]
				case "invalid-utf8":
					trust = "{\xff}"
				case "above-range":
					trust = `{"Pad":"☃",` + trust[1:]
				case "leading-whitespace":
					trust = " " + trust
				case "quota-room":
					trust = `{"Pad":"` + strings.Repeat("x", 2040-len(`{"Pad":""}`)) + `"}`
				case "root-grant":
					trust = trustPolicy("arn:aws:iam::123456789012:root")
				case "foreign-user":
					trust = trustPolicy("arn:aws:iam::999999999999:user/issuer")
				case "conditional-original":
					trust = strings.Replace(trust, `"Effect":`, `"Condition":{"StringEquals":{"sts:ExternalId":"grammar-one"}},"Effect":`, 1)
				case "wrong-action":
					trust = strings.Replace(trust, `"sts:AssumeRole"`, `"sts:GetCallerIdentity"`, 1)
				case "empty-principal":
					trust = trustPolicy("")
				case "model-room":
					trust = "{" + strings.Repeat(" ", 131072-len(trust)) + trust[1:]
				}
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trust))
			}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			if mode == "missing-account" {
				bundle.Account = ""
			}
			if checkCreateTrustGrammar(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) {
				t.Fatal("invalid grammar preflight passed")
			}
		})
	}
}
