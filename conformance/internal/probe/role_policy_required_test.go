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
)

func TestRequiredRolePolicyInputsWireAndPreservation(t *testing.T) {
	testRoleRejectionWireAndPreservation(t, "required")
}

func TestRoleNameBoundsWireAndPreservation(t *testing.T) {
	testRoleRejectionWireAndPreservation(t, "names")
}

func TestRolePolicyNameRejectionsWireAndPreservation(t *testing.T) {
	testRoleRejectionWireAndPreservation(t, "policy-names")
}

func TestRolePolicyDocumentRejectionsWireAndPreservation(t *testing.T) {
	testRoleRejectionWireAndPreservation(t, "policy-documents")
}

func TestUpdateTrustRejectionsWireAndPreservation(t *testing.T) {
	testRoleRejectionWireAndPreservation(t, "update-trust-documents")
}

func testRoleRejectionWireAndPreservation(t *testing.T, mode string) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	knownRole := func(name, roleID string) types.Role {
		return types.Role{RoleName: aws.String(name), RoleId: aws.String(roleID), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(7200)}
	}
	roles := []types.Role{knownRole(other, "id-other"), knownRole(role, "id-reader")}
	if mode != "required" {
		roles[0].Description, roles[1].Description = aws.String(""), aws.String("original reader")
		roles[0].MaxSessionDuration = aws.Int32(3600)
	}
	roleXML := func(v types.Role) string {
		description := ""
		if v.Description != nil {
			description = "<Description>" + *v.Description + "</Description>"
		}
		return "<RoleName>" + *v.RoleName + "</RoleName><RoleId>" + *v.RoleId + "</RoleId><Arn>" + *v.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate><AssumeRolePolicyDocument>" + *v.AssumeRolePolicyDocument + "</AssumeRolePolicyDocument><MaxSessionDuration>" + strconv.Itoa(int(aws.ToInt32(v.MaxSessionDuration))) + "</MaxSessionDuration>" + description
	}
	read := identityPolicy("iam:GetRole", *roles[1].Arn)
	// Distinct submitted text detects accidental replacement between originals.
	second := read + "\n"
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
	state := []step{
		{"ADMIN", "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("ListRolePolicies", "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{"ADMIN", "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"second"}}, 200, response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(second)+"</PolicyDocument>")},
		{"ADMIN", "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"SESSION", "GetRole", url.Values{"RoleName": {role}}, 200, response("GetRole", "<Role>"+roleXML(roles[1])+"</Role>")},
	}
	plan := append([]step(nil), state...)
	// Independent field inventory; none derives from the helper's request table.
	inputs := []struct {
		action, field string
		remaining     url.Values
	}{
		{"PutRolePolicy", "RoleName", url.Values{"PolicyName": {"read"}, "PolicyDocument": {read}}},
		{"PutRolePolicy", "PolicyName", url.Values{"RoleName": {role}, "PolicyDocument": {read}}},
		{"PutRolePolicy", "PolicyDocument", url.Values{"RoleName": {role}, "PolicyName": {"read"}}},
		{"GetRolePolicy", "RoleName", url.Values{"PolicyName": {"read"}}},
		{"GetRolePolicy", "PolicyName", url.Values{"RoleName": {role}}},
		{"ListRolePolicies", "RoleName", url.Values{}},
		{"DeleteRolePolicy", "RoleName", url.Values{"PolicyName": {"read"}}},
		{"DeleteRolePolicy", "PolicyName", url.Values{"RoleName": {role}}},
	}
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	for _, v := range inputs {
		for _, empty := range []bool{false, true} {
			params := url.Values{}
			for key, values := range v.remaining {
				params[key] = append([]string(nil), values...)
			}
			if empty {
				params.Set(v.field, "")
			}
			plan = append(plan, step{"ADMIN", v.action, params, 400, validation})
			plan = append(plan, state...)
		}
	}
	plan = append(plan, state...)
	if mode == "names" {
		plan = append([]step(nil), state...)
		// Independent seven-operation inventory and otherwise valid parameters.
		operations := []struct {
			action string
			params url.Values
		}{
			{"GetRole", url.Values{}},
			{"DeleteRole", url.Values{}},
			{"UpdateAssumeRolePolicy", url.Values{"PolicyDocument": {trust}}},
			{"PutRolePolicy", url.Values{"PolicyName": {"read"}, "PolicyDocument": {read}}},
			{"GetRolePolicy", url.Values{"PolicyName": {"read"}}},
			{"ListRolePolicies", url.Values{}},
			{"DeleteRolePolicy", url.Values{"PolicyName": {"read"}}},
		}
		maximum := "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzz_+=,.@-A09"
		if len(maximum) != 64 {
			t.Fatal("bad independent maximum fixture")
		}
		for _, operation := range operations {
			for i, target := range []string{"_", maximum, strings.Repeat("z", 65), "", "bad name", "!", "é"} {
				for _, caller := range []string{"ADMIN", "SESSION"} {
					params := url.Values{"RoleName": {target}}
					for key, values := range operation.params {
						params[key] = append([]string(nil), values...)
					}
					code, status := "ValidationError", 400
					if i < 2 {
						code, status = "NoSuchEntity", 404
						if caller == "SESSION" {
							code, status = "AccessDenied", 403
						}
					}
					plan = append(plan, step{caller, operation.action, params, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
					plan = append(plan, state...)
				}
			}
		}
		plan = append(plan, state...)
	}

	if mode == "policy-names" {
		plan = append([]step(nil), state...)
		maximum := "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" +
			"zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzzzz" + "zzzzzzzz_+=,.@-A09"
		if len(maximum) != 128 {
			t.Fatal("bad independent policy maximum fixture")
		}
		// Separate approved policy-name inventory; List has no PolicyName input.
		for _, operation := range []struct {
			action string
			fields url.Values
		}{
			{"PutRolePolicy", url.Values{"RoleName": {role}, "PolicyDocument": {read}}},
			{"GetRolePolicy", url.Values{"RoleName": {role}}},
			{"DeleteRolePolicy", url.Values{"RoleName": {role}}},
		} {
			for i, target := range []string{"_", maximum, strings.Repeat("z", 129), "", "bad name", "!", "é"} {
				for _, caller := range []string{"ADMIN", "SESSION"} {
					if i < 2 && operation.action == "PutRolePolicy" && caller == "ADMIN" {
						continue
					}
					params := url.Values{"PolicyName": {target}}
					for key, values := range operation.fields {
						params[key] = append([]string(nil), values...)
					}
					code, status := "ValidationError", 400
					if i < 2 {
						code, status = "NoSuchEntity", 404
						if caller == "SESSION" {
							code, status = "AccessDenied", 403
						}
					}
					plan = append(plan, step{caller, operation.action, params, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
					plan = append(plan, state...)
				}
			}
		}
		plan = append(plan, state...)
	}
	if mode == "policy-documents" {
		plan = append([]step(nil), state...)
		withID := func(id string) string { return `{"Id":"` + id + `",` + read[1:] }
		// Independent raw document inventory, never taken from the shared generator.
		documents := []string{"0", "\v" + read, "\x1f" + read, "\x00" + read,
			withID("Ā"), withID("😀"), strings.Repeat(" ", 131073-len(read)) + read}
		for _, text := range documents {
			for _, name := range []string{"read", "document-input"} {
				for _, caller := range []string{"ADMIN", "SESSION"} {
					code, status := "MalformedPolicyDocument", 400
					if caller == "SESSION" {
						code, status = "AccessDenied", 403
					}
					plan = append(plan, step{caller, "PutRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {name}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
					plan = append(plan, state...)
				}
			}
		}
		plan = append(plan, state...)
	}
	if mode == "update-trust-documents" {
		plan = append([]step(nil), state...)
		withID := func(id string) string { return `{"Id":"` + id + `",` + trust[1:] }
		// Independent raw document inventory, never taken from the shared generator.
		documents := []string{"0", "\v" + trust, "\x1f" + trust, "\x00" + trust,
			withID("Ā"), withID("😀"), strings.Repeat(" ", 131073-len(trust)) + trust}
		for _, text := range documents {
			for target, name := range []string{role, "_trust-replace-absent"} {
				for _, caller := range []string{"ADMIN", "SESSION"} {
					code, status := "MalformedPolicyDocument", 400
					if target == 1 {
						code, status = "NoSuchEntity", 404
					}
					if caller == "SESSION" {
						code, status = "AccessDenied", 403
					}
					plan = append(plan, step{caller, "UpdateAssumeRolePolicy", url.Values{"RoleName": {name}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
					plan = append(plan, state...)
				}
			}
		}
		plan = append(plan, state...)
	}
	expectedBound := 124
	if mode == "names" {
		expectedBound = 698
	} else if mode == "policy-names" {
		expectedBound = 292
	} else if mode == "policy-documents" || mode == "update-trust-documents" {
		expectedBound = 208
	}
	normalEnd := len(plan) - 6
	negativeCount := (normalEnd - 6) / 7
	if len(plan) != expectedBound {
		t.Fatal("wrong independent request bound")
	}
	type scenario struct {
		name         string
		at, status   int
		body, header string
		lost, cancel bool
		pass         bool
	}
	scenarios := []scenario{
		{name: "valid", at: -1, pass: true},
		{name: "wrong-code", at: 6, status: 400, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
		{name: "wrong-status", at: 6, status: 409, body: plan[6].body},
		{name: "wrong-namespace", at: 6, status: plan[6].status, body: strings.Replace(plan[6].body, queryNamespace("iam"), queryNamespace("sts"), 1)},
		{name: "uncorrelated-id", at: 6, status: plan[6].status, body: plan[6].body, header: "fedcba9876543210fedcba9876543210"},
		{name: "missing-message", at: 6, status: plan[6].status, body: strings.Replace(plan[6].body, "<Message>A &amp; B are invalid.</Message>", "", 1)},
		{name: "lost-put-response", at: 34, lost: true},
		{name: "canceled-policy-read", at: 37, lost: true, cancel: true},
		{name: "lost-delete-response", at: 90, lost: true},
	}
	corrupt := []string{
		strings.Replace(state[0].body, "id-reader", "changed-id", 1),
		strings.Replace(state[1].body, "<member>second</member>", "", 1),
		strings.Replace(state[2].body, url.QueryEscape(read), url.QueryEscape(identityPolicy("iam:DeleteRole", "*")), 1),
		strings.Replace(state[3].body, url.QueryEscape(second), url.QueryEscape(read), 1),
		strings.Replace(state[4].body, "<PolicyNames></PolicyNames>", "<PolicyNames><member>extra</member></PolicyNames>", 1),
		syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id),
	}
	for i, body := range corrupt {
		status := 200
		if i == 5 {
			status = 403
		}
		scenarios = append(scenarios, scenario{name: "baseline-property-" + strconv.Itoa(i), at: i, status: status, body: body}, scenario{name: "final-property-" + strconv.Itoa(i), at: normalEnd + i, status: status, body: body})
	}
	for negative := 0; negative < negativeCount; negative++ {
		at := 6 + negative*7
		scenarios = append(scenarios, scenario{name: "accepted-input-" + strconv.Itoa(negative), at: at, status: 200, body: validation})
		for i, body := range corrupt {
			status := 200
			if i == 5 {
				status = 403
			}
			scenarios = append(scenarios, scenario{name: "preservation-" + strconv.Itoa(negative) + "-" + strconv.Itoa(i), at: at + 1 + i, status: status, body: body})
		}
	}
	if mode != "required" {
		// Exercise lost/canceled responses at every control. Preservation corruptions
		// above exercise every public read; failures cannot suppress final verification.
		for negative := 0; negative < negativeCount; negative++ {
			at := 6 + negative*7
			scenarios = append(scenarios,
				scenario{name: "lost-control-" + strconv.Itoa(negative), at: at, lost: true},
				scenario{name: "canceled-control-" + strconv.Itoa(negative), at: at, lost: true, cancel: true},
				scenario{name: "wrong-code-" + strconv.Itoa(negative), at: at, status: plan[at].status, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)})
		}
	}
	if mode == "policy-documents" || mode == "update-trust-documents" {
		for negative := 0; negative < negativeCount; negative++ {
			at := 6 + negative*7
			scenarios = append(scenarios,
				scenario{name: "wrong-status-" + strconv.Itoa(negative), at: at, status: 409, body: plan[at].body},
				scenario{name: "wrong-namespace-" + strconv.Itoa(negative), at: at, status: plan[at].status, body: strings.Replace(plan[at].body, queryNamespace("iam"), queryNamespace("sts"), 1)},
				scenario{name: "uncorrelated-id-" + strconv.Itoa(negative), at: at, status: plan[at].status, body: plan[at].body, header: "fedcba9876543210fedcba9876543210"})
		}
	}
	if mode == "names" || mode == "policy-documents" || mode == "update-trust-documents" {
		// Complete immutable/trust/default fields must survive both inventory and
		// session reads, independently of the six collection/access corruptions above.
		for _, readAt := range []int{0, 5} {
			for field, change := range [][2]string{
				{role, "changed-name"}, {*roles[1].Arn, "arn:aws:iam::" + account + ":role/other"},
				{"<Path>/</Path>", "<Path>/changed/</Path>"},
				{date.Format(time.RFC3339), "2020-01-01T00:00:00Z"},
				{url.QueryEscape(trust), url.QueryEscape(trustPolicy("*"))},
				{"<MaxSessionDuration>7200</MaxSessionDuration>", "<MaxSessionDuration>3600</MaxSessionDuration>"},
				{"<Description>original reader</Description>", "<Description>changed</Description>"},
			} {
				body := strings.Replace(state[readAt].body, change[0], change[1], 1)
				for check := -1; check <= negativeCount; check++ {
					at := readAt
					if check == negativeCount {
						at = normalEnd + readAt
					} else if check >= 0 {
						at = 7 + check*7 + readAt
					}
					scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(readAt) + "-" + strconv.Itoa(field) + "-" + strconv.Itoa(check), at: at, status: 200, body: body})
				}
			}
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				steps = steps[:tc.at+1]
				if tc.at >= 6 && tc.at < normalEnd {
					steps = append(steps, state...)
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			finalStart := normalEnd
			if tc.at >= 0 && tc.at < 6 {
				finalStart = -1
			} else if tc.at >= 6 && tc.at < normalEnd {
				finalStart = tc.at + 1
			}
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected/unbounded required-policy request")
				}
				at := index
				expected := steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("final verification reused canceled caller context")
				}
				if finalStart >= 0 && at >= finalStart {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second || r.Context().Value(callerContextKey{}) != nil {
						t.Fatal("final verification lacks fresh independent bounded context")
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
				auth := r.Header.Get("Authorization")
				token := ""
				if expected.signer == "SESSION" {
					token = "synthetic-session-token"
				}
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != "127.0.0.1:1" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/iam/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatal("required-field parameters, signer or session token differ from independent oracle")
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
			bootstrap := aws.Credentials{AccessKeyID: "ADMIN", SecretAccessKey: "synthetic-only-secret"}
			bundle := Bundle{IAMEndpoint: "https://127.0.0.1:1", Region: "us-east-1"}
			sdk := func(key, token string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret", SessionToken: token}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			passed := false
			if mode != "required" {
				issued := aws.Credentials{AccessKeyID: "SESSION", SecretAccessKey: "synthetic-only-secret", SessionToken: "synthetic-session-token"}
				if mode == "names" {
					passed = checkRoleNameBounds(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, bootstrap, issued, bundle, roles, original)
				} else if mode == "update-trust-documents" {
					passed = checkUpdateTrustRejections(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, bootstrap, issued, bundle, roles, original, trust)
				} else if mode == "policy-documents" {
					passed = checkRolePolicyDocumentRejections(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, bootstrap, issued, bundle, roles, original)
				} else {
					passed = checkRolePolicyNameRejections(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, bootstrap, issued, bundle, roles, original)
				}
			} else {
				passed = checkRequiredRolePolicyInputs(ctx, sdk("ADMIN", ""), sdk("SESSION", "synthetic-session-token"), client, bootstrap, bundle, roles, original)
			}
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong required-policy result, verification bound or finalization")
			}
		})
	}
}
