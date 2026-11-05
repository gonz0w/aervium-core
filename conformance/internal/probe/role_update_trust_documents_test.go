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
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func TestUpdateTrustLifecycleSDKSequenceAndCleanup(t *testing.T) {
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
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	latin := "\t\r\n " + `{"Id":" ~` + string([]rune{0x7f, 0x80, 0xe9, 0xff}) + `<>&",` + trust[1:] + "\r\n\t"
	escaped := `{"Id":"\u0100\ud83d\ude00",` + trust[1:]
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
	update := func(text string) step {
		return step{"ADMIN", "UpdateAssumeRolePolicy", url.Values{"RoleName": {role}, "PolicyDocument": {text}}, 200, response("UpdateAssumeRolePolicy", "")}
	}

	state := []step{
		{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		list("read", "second"), get("read", read), get("second", second),
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	// Expected modified roles come from the independently submitted text; no other
	// field may change. The original state is checked after each restoration.
	plan := append([]step(nil), state...)
	for _, text := range documents {
		changed := roles[1]
		changed.AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(text), "+", "%20"))
		current := append([]step(nil), state...)
		current[0].body = response("ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(changed)+"</member></Roles><IsTruncated>false</IsTruncated>")
		current[5].body = response("GetRole", "<Role>"+roleXML(changed)+"</Role>")
		plan = append(plan, update(text))
		plan = append(plan, current...)
		plan = append(plan, update(trust))
		plan = append(plan, state...)
	}
	cleanup := append([]step{update(trust)}, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 55 {
		t.Fatal("wrong independent replacement bound")
	}

	type scenario struct {
		name         string
		at, status   int
		body, header string
		lost, cancel bool
		pass         bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 6 {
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
			for field, change := range [][2]string{{"<RoleName>" + role + "</RoleName>", "<RoleName>changed</RoleName>"}, {"</Description>", "</Description><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>unexpected</PermissionsBoundaryArn></PermissionsBoundary>"}, {"id-reader", "changed-id"}, {*roles[1].Arn, "changed-arn"}, {"<Path>/reader/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<AssumeRolePolicyDocument>", "<AssumeRolePolicyDocument>changed-"}, {"<MaxSessionDuration>7200</MaxSessionDuration>", "<MaxSessionDuration>3600</MaxSessionDuration>"}, {"<Description>original reader</Description>", "<Description>changed</Description>"}} {
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 48
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 48 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 6 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 49 {
					steps = steps[:tc.at+1]
				}
			}
			if (tc.at == 13 || tc.at == 27 || tc.at == 41) && !tc.cancel {
				steps = append(append([]step(nil), plan[:tc.at+1]...), state...)
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				finalStart = len(steps)
				steps = append(steps, cleanup...)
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
			passed := checkUpdateTrustLifecycle(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), roles, original, trust)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUpdateTrustPreflightGuards(t *testing.T) {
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
				roles[0].RoleName = aws.String("_TRUST-REPLACE-ABSENT")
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
			if checkUpdateTrustDocuments(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) || checkUpdateTrustRejections(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) {
				t.Fatal("invalid trust creation setup passed")
			}
		})
	}
}

func TestUpdateTrustQuotaSDKSequenceAndCleanup(t *testing.T) {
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
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	// Compact ASCII source plus literal Latin-1 metadata; the expected documents
	// are built independently of the probe's quota counter/generator.
	padding := 2048 - len(trust) - 8
	withID := func(n int) string { return `{"Id":"` + strings.Repeat("é", n) + `",` + trust[1:] }
	near, at, over := withID(padding-1), withID(padding), withID(padding+1)
	space := "\t\r\n " + at + "\n\t "
	if padding < 1 || len(at) <= 2048 {
		t.Fatal("bad independent trust character/byte fixture")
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
	update := func(text string) step {
		return step{"ADMIN", "UpdateAssumeRolePolicy", url.Values{"RoleName": {role}, "PolicyDocument": {text}}, 200, response("UpdateAssumeRolePolicy", "")}
	}

	state := []step{
		{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		list("read", "second"), get("read", read), get("second", second),
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	var plan []step
	snapshots := map[int][]types.Role{}
	appendState := func(text string) {
		changed := append([]types.Role(nil), roles...)
		changed[1].AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(text), "+", "%20"))
		current := append([]step(nil), state...)
		current[0].body = response("ListRoles", "<Roles><member>"+roleXML(changed[0])+"</member><member>"+roleXML(changed[1])+"</member></Roles><IsTruncated>false</IsTruncated>")
		current[5].body = response("GetRole", "<Role>"+roleXML(changed[1])+"</Role>")
		snapshots[len(plan)] = changed
		snapshots[len(plan)+5] = changed[1:]
		plan = append(plan, current...)
	}
	reject := func(target, current, key, code string, status int) {
		plan = append(plan, step{key, "UpdateAssumeRolePolicy", url.Values{"RoleName": {target}, "PolicyDocument": {over}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
		appendState(current)
	}
	appendState(trust)
	reject(role, trust, "ADMIN", "LimitExceeded", 409)
	reject(role, trust, "SESSION", "AccessDenied", 403)
	for _, text := range []string{near, at, at, space} {
		plan = append(plan, update(text))
		appendState(text)
	}
	reject(role, space, "ADMIN", "LimitExceeded", 409)
	reject(role, space, "SESSION", "AccessDenied", 403)
	// The target name and expected errors are independent of helper constants.
	reject("_trust-replace-absent", space, "ADMIN", "NoSuchEntity", 404)
	reject("_trust-replace-absent", space, "SESSION", "AccessDenied", 403)
	plan = append(plan, update(trust))
	appendState(trust)
	cleanup := append([]step{update(trust)}, state...)
	if len(plan) != 83 {
		t.Fatal("wrong independent quota request bound")
	}

	type scenario struct {
		name         string
		at, status   int
		body, header string
		lost, cancel bool
		pass         bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 6 {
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
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		for index, known := range snapshots[at] {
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
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
			}
		}

	}
	for _, at := range []int{6, 13, 48, 55, 62, 69} {
		for _, bad := range []struct {
			label        string
			status       int
			body, header string
		}{
			{"accepted", 200, response("UpdateAssumeRolePolicy", ""), ""},
			{"wrong-code", plan[at].status, syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id), ""},
			{"wrong-status", 400, plan[at].body, ""},
			{"wrong-namespace", plan[at].status, strings.Replace(plan[at].body, queryNamespace("iam"), "urn:wrong", 1), ""},
			{"uncorrelated-id", plan[at].status, plan[at].body, "different-request-id"},
			{"missing-message", plan[at].status, strings.Replace(plan[at].body, "<Message>A &amp; B are invalid.</Message>", "", 1), ""},
		} {
			scenarios = append(scenarios, scenario{name: "rejection-" + strconv.Itoa(at) + "-" + bad.label, at: at, status: bad.status, body: bad.body, header: bad.header})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 76
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 76 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 6 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 77 {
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
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			bundle := Bundle{Account: account, Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			passed := checkUpdateTrustQuota(ctx, sdk("ADMIN", ""), sdk("SESSION", issued.SessionToken), client, bootstrap, issued, bundle, roles, original, trust)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUpdateTrustQuotaPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-admin-key", "missing-admin-secret", "missing-session-key", "missing-session-secret", "missing-client", "missing-admin", "missing-session", "missing-role", "empty-role", "duplicate-role", "missing-policy", "empty-policy", "unordered-policies", "absent-name-collision", "bad-encoded-trust", "mismatched-trust", "invalid-json", "nonobject", "existing-id", "invalid-utf8", "above-range", "leading-whitespace", "quota-room", "model-room"} {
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
				roles[0].RoleName = aws.String("_TRUST-REPLACE-ABSENT")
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
			if checkUpdateTrustQuota(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) {
				t.Fatal("invalid quota preflight passed")
			}
		})
	}
}

func TestUpdateTrustGrammarSDKSequenceAndCleanup(t *testing.T) {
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
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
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
	update := func(text string) step {
		return step{"ADMIN", "UpdateAssumeRolePolicy", url.Values{"RoleName": {role}, "PolicyDocument": {text}}, 200, response("UpdateAssumeRolePolicy", "")}
	}

	state := []step{
		{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		list("read", "second"), get("read", read), get("second", second),
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	var plan []step
	snapshots := map[int][]types.Role{}
	appendState := func(text string) {
		changed := append([]types.Role(nil), roles...)
		changed[1].AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(text), "+", "%20"))
		current := append([]step(nil), state...)
		current[0].body = response("ListRoles", "<Roles><member>"+roleXML(changed[0])+"</member><member>"+roleXML(changed[1])+"</member></Roles><IsTruncated>false</IsTruncated>")
		current[5].body = response("GetRole", "<Role>"+roleXML(changed[1])+"</Role>")
		snapshots[len(plan)] = changed
		snapshots[len(plan)+5] = changed[1:]
		plan = append(plan, current...)
	}
	appendState(trust)
	for _, text := range valid {
		plan = append(plan, update(text))
		appendState(text)
	}
	rawIndices := []int{}
	for _, text := range invalid {
		for _, signer := range []string{"ADMIN", "SESSION"} {
			code, status := "MalformedPolicyDocument", 400
			if signer == "SESSION" {
				code, status = "AccessDenied", 403
			}
			rawIndices = append(rawIndices, len(plan))
			plan = append(plan, step{signer, "UpdateAssumeRolePolicy", url.Values{"RoleName": {role}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
			appendState(space)
		}
	}
	plan = append(plan, update(trust))
	appendState(trust)
	cleanup := append([]step{update(trust)}, state...)
	if len(plan) != 426 {
		t.Fatal("wrong independent trust grammar request bound")
	}
	type scenario struct {
		name         string
		at, status   int
		body, header string
		lost, cancel bool
		pass         bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}, {name: "lost-committed-first", at: 6, lost: true}, {name: "lost-committed-final", at: 34, lost: true}}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 6 {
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
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		for index, known := range snapshots[at] {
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
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
			}
		}

	}
	for _, at := range rawIndices {
		for _, bad := range []struct {
			label        string
			status       int
			body, header string
		}{
			{"accepted", 200, response("UpdateAssumeRolePolicy", ""), ""},
			{"wrong-code", plan[at].status, syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id), ""},
			{"wrong-status", 500, plan[at].body, ""},
			{"wrong-namespace", plan[at].status, strings.Replace(plan[at].body, queryNamespace("iam"), "urn:wrong", 1), ""},
			{"uncorrelated-id", plan[at].status, plan[at].body, "different-request-id"},
			{"missing-message", plan[at].status, strings.Replace(plan[at].body, "<Message>A &amp; B are invalid.</Message>", "", 1), ""},
		} {
			scenarios = append(scenarios, scenario{name: "rejection-" + strconv.Itoa(at) + "-" + bad.label, at: at, status: bad.status, body: bad.body, header: bad.header})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 419
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 419 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 6 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 420 {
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
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
			bundle := Bundle{Account: account, Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			passed := checkUpdateTrustGrammar(ctx, sdk("ADMIN", ""), sdk("SESSION", issued.SessionToken), client, bootstrap, issued, bundle, roles, original, trust)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUpdateTrustGrammarPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-admin-key", "missing-admin-secret", "missing-session-key", "missing-session-secret", "missing-client", "missing-admin", "missing-session", "missing-role", "empty-role", "duplicate-role", "missing-policy", "empty-policy", "unordered-policies", "absent-name-collision", "bad-encoded-trust", "mismatched-trust", "invalid-json", "nonobject", "existing-id", "invalid-utf8", "above-range", "leading-whitespace", "quota-room", "model-room", "root-grant", "foreign-user", "conditional-original", "wrong-action", "empty-principal", "missing-role-arn", "foreign-role-arn"} {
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
				roles[0].RoleName = aws.String("_TRUST-REPLACE-ABSENT")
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
			if checkUpdateTrustGrammar(context.Background(), admin, session, client, bootstrap, issued, bundle, roles, original, trust) {
				t.Fatal("invalid grammar preflight passed")
			}
		})
	}
}

func TestTrustArrayAuthorizationSDKSequenceAndRestoration(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}
	const name = "trust-array-session"
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	second := read + "\n\n"
	original := []knownPolicy{{"read", read}, {"second", second}}
	principal := "arn:aws:iam::" + account + ":user/issuer"
	trust := trustPolicy(principal)
	user := types.User{UserName: aws.String("issuer"), UserId: aws.String("id-issuer"), Arn: aws.String(principal), Path: aws.String("/"), CreateDate: &date}
	userBody := "<User><UserName>issuer</UserName><UserId>id-issuer</UserId><Arn>" + principal + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate></User>"
	userKey, userSecret := strings.Repeat("U", 20), strings.Repeat("u", 40)
	retainedKey, retainedSecret, retainedToken := strings.Repeat("R", 20), strings.Repeat("r", 40), strings.Repeat("t", 40)
	// Literal independent expected documents and decision table, never the generator.
	root := "arn:aws:iam::" + account + ":root"
	last := `{"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":["` + root + `","` + principal + `"]}}`
	first := `{"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":["` + principal + `","` + root + `"]}}`
	rootOnly := `{"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":["` + root + `"]}}`
	conditional := `{"Condition":{"StringEquals":{"sts:ExternalId":["decision-one","decision-two"]}},"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":"` + principal + `"}}`
	deny := `{"Condition":{"StringEquals":{"sts:ExternalId":["decision-one","decision-two"]}},"Effect":"Deny","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":"` + principal + `"}}`
	minimum, maximum := "z_", strings.Repeat("x", 1209)+"AZaz09_+=,.@:/z"
	caseMaximum := strings.Repeat("x", 1209) + "AZaz09_+=,.@:/Z"
	boundary := `{"Condition":{"StringEquals":{"sts:ExternalId":["z_","` + maximum + `"]}},"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":"` + principal + `"}}`
	boundaryDeny := `{"Condition":{"StringEquals":{"sts:ExternalId":["z_","` + maximum + `"]}},"Effect":"Deny","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":"` + principal + `"}}`
	direct := `{"Effect":"Allow","Action":["STS:ASSUMEROLE","sts:AssumeRole"],"Principal":{"AWS":"` + principal + `"}}`
	if len(minimum) != 2 || len(maximum) != 1224 || len(caseMaximum) != 1224 || maximum[:1223] != caseMaximum[:1223] {
		t.Fatal("independent conditional boundary fixtures differ")
	}
	doc := func(entry string) string { return `{"Version":"2012-10-17","Statement":` + entry + `}` }
	type decision struct {
		external *string
		allowed  bool
	}
	phases := []struct {
		text     string
		attempts []decision
	}{
		{doc(last), []decision{{nil, true}}},
		{doc(first), []decision{{nil, true}}},
		{doc(rootOnly), []decision{{nil, false}}},
		{doc(conditional), []decision{{aws.String("decision-one"), true}, {aws.String("decision-two"), true}, {nil, false}, {aws.String("wrong-value"), false}, {aws.String("Decision-one"), false}}},
		{doc("[" + last + "," + deny + "]"), []decision{{aws.String("decision-one"), false}, {aws.String("decision-two"), false}, {nil, true}, {aws.String("wrong-value"), true}}},
		{doc("[" + deny + "," + last + "]"), []decision{{aws.String("decision-one"), false}, {aws.String("decision-two"), false}, {nil, true}}},
		{doc(boundary), []decision{{aws.String(minimum), true}, {aws.String(maximum), true}, {nil, false}, {aws.String("Z_"), false}, {aws.String(caseMaximum), false}}},
		{doc("[" + direct + "," + boundaryDeny + "]"), []decision{{aws.String(minimum), false}, {aws.String(maximum), false}, {nil, true}}},
		{doc("[" + boundaryDeny + "," + direct + "]"), []decision{{aws.String(minimum), false}, {aws.String(maximum), false}, {nil, true}}},
	}
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		service, signer, action string
		params                  url.Values
		status                  int
		body                    string
	}
	state := []step{
		{"iam", "ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		{"iam", "ADMIN", "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("iam", "ListRolePolicies", "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"iam", "ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{"iam", "ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"second"}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(second)+"</PolicyDocument>")},
		{"iam", "ADMIN", "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("iam", "ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"iam", retainedKey, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
		{"iam", "ADMIN", "GetUser", url.Values{"UserName": {"issuer"}}, 200, response("iam", "GetUser", userBody)},
		{"iam", "ADMIN", "ListUserPolicies", url.Values{"UserName": {"issuer"}, "MaxItems": {"1000"}}, 200, response("iam", "ListUserPolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
	}
	update := func(text string) step {
		return step{"iam", "ADMIN", "UpdateAssumeRolePolicy", url.Values{"RoleName": {role}, "PolicyDocument": {text}}, 200, response("iam", "UpdateAssumeRolePolicy", "")}
	}
	var plan []step
	snapshots := map[int][]types.Role{}
	appendState := func(text string) {
		current := append([]types.Role(nil), roles...)
		current[1].AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(text), "+", "%20"))
		steps := append([]step(nil), state...)
		steps[0].body = response("iam", "ListRoles", "<Roles><member>"+roleXML(current[0])+"</member><member>"+roleXML(current[1])+"</member></Roles><IsTruncated>false</IsTruncated>")
		steps[5].body = response("iam", "GetRole", "<Role>"+roleXML(current[1])+"</Role>")
		snapshots[len(plan)] = current
		snapshots[len(plan)+5] = current[1:]
		plan = append(plan, steps...)
	}
	appendState(trust)
	freshCredentials := []aws.Credentials{}
	sessions := map[int]int{}
	updates := []int{}
	rawIndices := map[int]bool{}
	for _, phase := range phases {
		updates = append(updates, len(plan))
		plan = append(plan, update(phase.text))
		appendState(phase.text)
		current := roles[1]
		current.AssumeRolePolicyDocument = aws.String(strings.ReplaceAll(url.QueryEscape(phase.text), "+", "%20"))
		for _, want := range phase.attempts {
			params := url.Values{"RoleArn": {*roles[1].Arn}, "RoleSessionName": {name}, "DurationSeconds": {"900"}}
			if want.external != nil {
				params.Set("ExternalId", *want.external)
			}
			if want.allowed {
				n := len(freshCredentials)
				creds := aws.Credentials{AccessKeyID: fmt.Sprintf("FRESH%015d", n), SecretAccessKey: fmt.Sprintf("%040d", 100+n), SessionToken: fmt.Sprintf("%040d", 200+n)}
				freshCredentials = append(freshCredentials, creds)
				sessions[len(plan)] = n
				plan = append(plan, step{"sts", userKey, "AssumeRole", params, 200, "dynamic-session"})
				snapshots[len(plan)] = []types.Role{current}
				plan = append(plan, step{"iam", creds.AccessKeyID, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(current)+"</Role>")},
					step{"sts", creds.AccessKeyID, "GetCallerIdentity", nil, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-reader:"+name+"</UserId><Arn>arn:aws:sts::"+account+":assumed-role/"+role+"/"+name+"</Arn>")})
			} else {
				plan = append(plan, step{"sts", userKey, "AssumeRole", params, 403, syntheticError(queryNamespace("sts"), "Sender", "AccessDenied", id)})
				rawIndices[len(plan)] = true
				plan = append(plan, step{"sts", userKey, "AssumeRole", params, 403, syntheticError(queryNamespace("sts"), "Sender", "AccessDenied", id)})
			}
			appendState(phase.text)
		}
	}
	normalEnd := len(plan)
	cleanup := append([]step{update(trust)}, state...)
	plan = append(plan, cleanup...)
	snapshots[normalEnd+1] = roles
	snapshots[normalEnd+6] = roles[1:]
	if normalEnd != 360 || len(plan) != 369 || len(sessions) != 11 || len(updates) != 9 {
		t.Fatal("wrong independent trust decision request/allocation bound")
	}
	type scenario struct {
		name                       string
		at, status                 int
		body, header, sessionFault string
		lost, cancel, pass         bool
		nilIAM, nilSTS             bool
	}
	scenarios := []scenario{{name: "nil-fresh-IAM", at: 17, status: 200, body: "dynamic-session", nilIAM: true}, {name: "nil-fresh-STS", at: 17, status: 200, body: "dynamic-session", nilSTS: true}, {name: "valid", at: -1, pass: true}, {name: "lost-first-trust-write", at: updates[0], lost: true}, {name: "lost-final-trust-write", at: updates[5], lost: true}}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 8 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if v.status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace(v.service), "Sender", "AccessDenied", id)})
		}
		if v.status == 403 {
			scenarios = append(scenarios,
				scenario{name: "accepted-decision-" + strconv.Itoa(at), at: at, status: 200, body: response("sts", "AssumeRole", "")},
				scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("sts"), "Sender", "ValidationError", id)},
				scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 500, body: v.body},
				scenario{name: "wrong-id-" + strconv.Itoa(at), at: at, status: 403, body: v.body, header: "invalid-header"},
				scenario{name: "long-message-" + strconv.Itoa(at), at: at, status: 403, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "<Message>"+strings.Repeat("x", 1025)+"</Message>", 1)})
		}
		if rawIndices[at] {
			for _, change := range [][2]string{{queryNamespace("sts"), queryNamespace("iam")}, {"<Type>Sender</Type>", "<Type>Receiver</Type>"}, {id, "fedcba9876543210fedcba9876543210"}, {"<Message>A &amp; B are invalid.</Message>", ""}} {
				scenarios = append(scenarios, scenario{name: "raw-envelope-" + strconv.Itoa(at) + "-" + strconv.Itoa(len(scenarios)), at: at, status: 403, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
			scenarios = append(scenarios, scenario{name: "raw-header-correlation-" + strconv.Itoa(at), at: at, status: 403, body: v.body, header: "fedcba9876543210fedcba9876543210"})
		}
		if _, ok := sessions[at]; ok {
			for _, field := range []string{"key", "secret", "token", "duration-short", "duration-long", "nonutc", "id", "arn", "packed", "unsupported", "retained-key", "retained-secret", "retained-token"} {
				scenarios = append(scenarios, scenario{name: "session-" + strconv.Itoa(at) + "-" + field, at: at, status: 200, body: "dynamic-session", sessionFault: field})
			}
			if sessions[at] > 0 {
				for _, field := range []string{"reused-key", "reused-secret", "reused-token"} {
					scenarios = append(scenarios, scenario{name: "session-" + strconv.Itoa(at) + "-" + field, at: at, status: 200, body: "dynamic-session", sessionFault: field})
				}
			}
		}
		if v.action == "GetCallerIdentity" {
			for _, field := range []string{"Account", "UserId", "Arn"} {
				scenarios = append(scenarios, scenario{name: "identity-" + strconv.Itoa(at) + "-" + field, at: at, status: 200, body: strings.Replace(v.body, "<"+field+">", "<"+field+">changed-", 1)})
			}
		}
		if v.action == "GetUser" {
			for _, change := range [][2]string{{"<UserName>issuer", "<UserName>changed"}, {"id-issuer", "id-changed"}, {principal, "arn:aws:iam::999999999999:user/issuer"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "0001-01-01T00:00:00Z"}, {"</User>", "<PasswordLastUsed>2026-10-05T00:00:00Z</PasswordLastUsed></User>"}} {
				scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(len(scenarios)), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListRolePolicies" || v.action == "ListUserPolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(v.body, change[0], change[1], 1)
				if body != v.body {
					scenarios = append(scenarios, scenario{name: "policy-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if v.action == "GetRolePolicy" {
			for field, change := range [][2]string{{"<RoleName>", "<RoleName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "policy-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListRoles" {
			for field, change := range [][2]string{{"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}, {"<member>" + roleXML(snapshots[at][0]) + "</member>", ""}, {"</Roles>", "<member>" + roleXML(roles[0]) + "</member></Roles>"}} {
				scenarios = append(scenarios, scenario{name: "role-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		for index, known := range snapshots[at] {
			for field, change := range [][2]string{{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"}, {"<Path>" + *known.Path + "</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "0001-01-01T00:00:00Z"}, {*known.AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*"))}, {"<MaxSessionDuration>" + strconv.Itoa(int(*known.MaxSessionDuration)) + "</MaxSessionDuration>", "<MaxSessionDuration>1000</MaxSessionDuration>"}, {"<Description>", "<Description>changed-"}, {"</MaxSessionDuration>", "</MaxSessionDuration><RoleLastUsed><Region>unexpected</Region></RoleLastUsed>"}} {
				body := strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
				scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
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
					if tc.at >= 8 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at > normalEnd {
					steps = steps[:tc.at+1]
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index, factoryIAM, factorySTS := 0, 0, 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded trust decision request")
				}
				at, v := index, steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("restoration reused canceled caller")
				}
				if finalStart >= 0 && at >= finalStart {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second || r.Context().Value(callerContextKey{}) != nil {
						t.Fatal("restoration lacks fresh bounded background context")
					}
				} else if r.Context().Value(callerContextKey{}) != true {
					t.Fatal("request lost caller context")
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				version, host := "2010-05-08", "127.0.0.1:1"
				if v.service == "sts" {
					version, host = "2011-06-15", "127.0.0.1:2"
				}
				want := url.Values{"Action": {v.action}, "Version": {version}}
				for key, values := range v.params {
					want[key] = values
				}
				token := ""
				if v.signer == retainedKey {
					token = retainedToken
				}
				for _, fresh := range freshCredentials {
					if v.signer == fresh.AccessKeyID {
						token = fresh.SessionToken
					}
				}
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+v.signer+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/"+v.service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatalf("request %d differs from independent trust decision oracle", at)
				}
				if tc.lost && at == tc.at {
					if tc.cancel {
						cancel()
						return nil, context.Canceled
					}
					return nil, context.DeadlineExceeded
				}
				body := v.body
				if body == "dynamic-session" {
					fresh := freshCredentials[sessions[at]]
					expiration := time.Now().Add(900 * time.Second).UTC().Format(time.RFC3339)
					assumedID, arn := "id-reader:"+name, "arn:aws:sts::"+account+":assumed-role/"+role+"/"+name
					packed, extra := "0", ""
					if at == tc.at {
						switch tc.sessionFault {
						case "key":
							fresh.AccessKeyID = "short"
						case "secret":
							fresh.SecretAccessKey = "short"
						case "token":
							fresh.SessionToken = "short"
						case "duration-short":
							// Fixed outliers cannot enter the observed call interval
							// when signing/decoding crosses a whole-second boundary.
							expiration = "2000-01-01T00:00:00Z"
						case "duration-long":
							expiration = "9999-12-31T23:59:59Z"
						case "nonutc":
							expiration = time.Now().Add(900 * time.Second).In(time.FixedZone("offset", 3600)).Format(time.RFC3339)
						case "id":
							assumedID = "changed-id"
						case "arn":
							arn = "changed-arn"
						case "packed":
							packed = "1"
						case "unsupported":
							extra = "<SourceIdentity>unexpected</SourceIdentity>"
						case "retained-key":
							fresh.AccessKeyID = retainedKey
						case "retained-secret":
							fresh.SecretAccessKey = retainedSecret
						case "retained-token":
							fresh.SessionToken = retainedToken
						case "reused-key":
							fresh.AccessKeyID = freshCredentials[0].AccessKeyID
						case "reused-secret":
							fresh.SecretAccessKey = freshCredentials[0].SecretAccessKey
						case "reused-token":
							fresh.SessionToken = freshCredentials[0].SessionToken
						}
					}
					body = response("sts", "AssumeRole", "<Credentials><AccessKeyId>"+fresh.AccessKeyID+"</AccessKeyId><SecretAccessKey>"+fresh.SecretAccessKey+"</SecretAccessKey><SessionToken>"+fresh.SessionToken+"</SessionToken><Expiration>"+expiration+"</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>"+assumedID+"</AssumedRoleId><Arn>"+arn+"</Arn></AssumedRoleUser><PackedPolicySize>"+packed+"</PackedPolicySize>"+extra)
				}
				header := id
				if at == tc.at && tc.header != "" {
					header = tc.header
				}
				return &http.Response{StatusCode: v.status, Header: http.Header{"X-Amzn-Requestid": {header}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})}
			config := func(credentials aws.Credentials) aws.Config {
				return aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}
			}
			iamClient := func(credentials aws.Credentials) *iam.Client {
				return iam.NewFromConfig(config(credentials), func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1/") })
			}
			stsClient := func(credentials aws.Credentials) *sts.Client {
				return sts.NewFromConfig(config(credentials), func(o *sts.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:2/") })
			}
			makeIAM := func(credentials aws.Credentials) *iam.Client {
				if factoryIAM >= len(freshCredentials) || credentials != freshCredentials[factoryIAM] {
					t.Fatal("fresh IAM factory received unexpected credentials")
				}
				factoryIAM++
				if tc.nilIAM {
					return nil
				}
				return iamClient(credentials)
			}
			makeSTS := func(credentials aws.Credentials) *sts.Client {
				if factorySTS >= len(freshCredentials) || credentials != freshCredentials[factorySTS] {
					t.Fatal("fresh STS factory received unexpected credentials")
				}
				factorySTS++
				if tc.nilSTS {
					return nil
				}
				return stsClient(credentials)
			}
			source := aws.Credentials{AccessKeyID: userKey, SecretAccessKey: userSecret}
			issued := aws.Credentials{AccessKeyID: retainedKey, SecretAccessKey: retainedSecret, SessionToken: retainedToken}
			passed := checkTrustArrayAuthorization(ctx, iamClient(aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-admin-secret"}), iamClient(issued), stsClient(source), client, makeIAM, makeSTS, source, issued, Bundle{Account: account, Region: "us-east-1", STSEndpoint: "https://127.0.0.1:2/"}, user, roles, original, trust)
			if passed != tc.pass || index != len(steps) || factoryIAM != factorySTS {
				t.Fatal("wrong trust decision result, request bound or restoration")
			}
			if tc.pass && factoryIAM != 11 {
				t.Fatal("wrong successful session allocation inventory")
			}
		})
	}
}

func TestTrustArrayAuthorizationPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-token", "missing-admin-key", "missing-admin-secret", "missing-session-key", "missing-session-secret", "missing-client", "missing-admin", "missing-session", "missing-role", "empty-role", "duplicate-role", "missing-policy", "empty-policy", "unordered-policies", "absent-name-collision", "bad-encoded-trust", "mismatched-trust", "invalid-json", "nonobject", "existing-id", "invalid-utf8", "above-range", "leading-whitespace", "quota-room", "model-room", "root-grant", "foreign-user", "conditional-original", "wrong-action", "empty-principal", "missing-role-arn", "foreign-role-arn", "missing-account", "empty-second-policy", "empty-role-id", "missing-issuer", "missing-IAM-factory", "missing-STS-factory", "source-token", "empty-user-name", "empty-user-path", "empty-user-id", "missing-user-date", "unsupported-user", "foreign-user-arn", "boundary-trust-quota-room"} {
		t.Run(mode, func(t *testing.T) {
			trust := trustPolicy("arn:aws:iam::123456789012:user/issuer")
			roles := []types.Role{{RoleName: aws.String("fixture-other")}, {RoleName: aws.String("fixture-reader"), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::123456789012:role/fixture-reader"), AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust))}}
			original := []knownPolicy{{"read", "synthetic-read"}, {"second", "synthetic-second"}}
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			user := types.User{UserName: aws.String("issuer"), UserId: aws.String("id-issuer"), Path: aws.String("/"), Arn: aws.String("arn:aws:iam::123456789012:user/issuer"), CreateDate: &date}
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
			stsSDK := func(credentials aws.Credentials) *sts.Client {
				return sts.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *sts.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:2/") })
			}
			issuer, makeIAM, makeSTS := stsSDK(bootstrap), sdk, stsSDK
			switch mode {
			case "missing-account":
			case "empty-second-policy":
				original[1].name = ""
			case "empty-role-id":
				roles[1].RoleId = nil
			case "missing-issuer":
				issuer = nil
			case "missing-IAM-factory":
				makeIAM = nil
			case "missing-STS-factory":
				makeSTS = nil
			case "source-token":
				bootstrap.SessionToken = "unexpected"
			case "empty-user-name":
				user.UserName = nil
			case "empty-user-path":
				user.Path = nil
			case "empty-user-id":
				user.UserId = nil
			case "missing-user-date":
				user.CreateDate = nil
			case "unsupported-user":
				user.PasswordLastUsed = &date
			case "foreign-user-arn":
				user.Arn = aws.String("arn:aws:iam::999999999999:user/issuer")
			case "boundary-trust-quota-room":
				user.Path = aws.String("/" + strings.Repeat("p", 500) + "/")
				user.Arn = aws.String("arn:aws:iam::123456789012:user" + *user.Path + "issuer")
				trust = trustPolicy(*user.Arn)
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trust))
				if _, _, ok := trustGrammarDocuments("123456789012", *roles[1].Arn, *roles[1].RoleName, trust); !ok || !userFields(&user, "issuer", *user.Path, "123456789012") {
					t.Fatal("quota guard fixture does not satisfy earlier source checks")
				}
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
				roles[0].RoleName = aws.String("_TRUST-REPLACE-ABSENT")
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
			if checkTrustArrayAuthorization(context.Background(), admin, session, issuer, client, makeIAM, makeSTS, bootstrap, issued, bundle, user, roles, original, trust) {
				t.Fatal("invalid grammar preflight passed")
			}
		})
	}
}
