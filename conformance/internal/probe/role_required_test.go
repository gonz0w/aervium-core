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

func TestRequiredRoleInputsWireAndRestoration(t *testing.T) {
	const account, name, id = "123456789012", "fixture-required", "0123456789abcdef0123456789abcdef"
	trust := trustPolicy("arn:aws:iam::" + account + ":user/issuer")
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	role := func(name, roleID string, duration int32) types.Role {
		return types.Role{RoleName: aws.String(name), RoleId: aws.String(roleID), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(duration)}
	}
	original := []types.Role{role("fixture-other", "id-other", 3600), role("fixture-reader", "id-reader", 7200)}
	inventory := "<Roles>"
	for _, v := range original {
		inventory += "<member><RoleName>" + *v.RoleName + "</RoleName><RoleId>" + *v.RoleId + "</RoleId><Arn>" + *v.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate><AssumeRolePolicyDocument>" + *v.AssumeRolePolicyDocument + "</AssumeRolePolicyDocument><MaxSessionDuration>" + strconv.Itoa(int(*v.MaxSessionDuration)) + "</MaxSessionDuration></member>"
	}
	inventory += "</Roles><IsTruncated>false</IsTruncated>"
	listBody := `<ListRolesResponse xmlns="` + queryNamespace("iam") + `"><ListRolesResult>` + inventory + `</ListRolesResult><ResponseMetadata><RequestId>` + id + `</RequestId></ResponseMetadata></ListRolesResponse>`
	absentBody := syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)
	type step struct {
		service, signer string
		params          url.Values
		status          int
		body            string
	}
	list := step{"iam", "ADMIN", url.Values{"Action": {"ListRoles"}, "Version": {"2010-05-08"}, "MaxItems": {"1000"}}, 200, listBody}
	absent := step{"iam", "ADMIN", url.Values{"Action": {"GetRole"}, "Version": {"2010-05-08"}, "RoleName": {name}}, 404, absentBody}
	cleanup := []step{{"iam", "ADMIN", url.Values{"Action": {"DeleteRole"}, "Version": {"2010-05-08"}, "RoleName": {name}}, 404, absentBody}, absent, list}
	plan := []step{list, absent}
	// Independent request oracles: each pair differs only by omitted vs present-empty.
	inputs := []struct {
		service, action, field string
		remaining              url.Values
	}{
		{"iam", "CreateRole", "RoleName", url.Values{"AssumeRolePolicyDocument": {trust}}},
		{"iam", "CreateRole", "AssumeRolePolicyDocument", url.Values{"RoleName": {name}}},
		{"iam", "GetRole", "RoleName", url.Values{}},
		{"iam", "DeleteRole", "RoleName", url.Values{}},
		{"iam", "UpdateAssumeRolePolicy", "RoleName", url.Values{"PolicyDocument": {trust}}},
		{"iam", "UpdateAssumeRolePolicy", "PolicyDocument", url.Values{"RoleName": {"fixture-reader"}}},
		{"sts", "AssumeRole", "RoleArn", url.Values{"RoleSessionName": {"required-session"}}},
		{"sts", "AssumeRole", "RoleSessionName", url.Values{"RoleArn": {"arn:aws:iam::123456789012:role/fixture-reader"}}},
	}
	for _, v := range inputs {
		for _, empty := range []bool{false, true} {
			params := url.Values{"Action": {v.action}, "Version": {"2010-05-08"}}
			signer := "ADMIN"
			if v.service == "sts" {
				params.Set("Version", "2011-06-15")
				signer = "USER"
			}
			for key, values := range v.remaining {
				params[key] = append([]string(nil), values...)
			}
			if empty {
				params.Set(v.field, "")
			}
			plan = append(plan, step{v.service, signer, params, 400, syntheticError(queryNamespace(v.service), "Sender", "ValidationError", id)}, list)
		}
	}
	plan = append(plan, cleanup...)
	if len(plan) != 37 {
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
		{name: "incomplete-baseline", at: 0, status: 200, body: strings.Replace(listBody, "<IsTruncated>false", "<IsTruncated>true", 1)},
		{name: "preexisting-name", at: 1, status: 200, body: `<GetRoleResponse xmlns="` + queryNamespace("iam") + `"><GetRoleResult><Role><RoleName>` + name + `</RoleName><RoleId>preexisting-id</RoleId><Path>/</Path><Arn>arn:aws:iam::` + account + `:role/` + name + `</Arn><CreateDate>` + date.Format(time.RFC3339) + `</CreateDate><AssumeRolePolicyDocument>` + url.QueryEscape(trust) + `</AssumeRolePolicyDocument><MaxSessionDuration>3600</MaxSessionDuration></Role></GetRoleResult><ResponseMetadata><RequestId>` + id + `</RequestId></ResponseMetadata></GetRoleResponse>`},
		{name: "wrong-code", at: 2, status: 400, body: syntheticError(queryNamespace("iam"), "Sender", "MalformedPolicyDocument", id)},
		{name: "wrong-status", at: 2, status: 403, body: plan[2].body},
		{name: "wrong-namespace", at: 2, status: 400, body: syntheticError(queryNamespace("sts"), "Sender", "ValidationError", id)},
		{name: "uncorrelated-id", at: 2, status: 400, body: plan[2].body, header: "fedcba9876543210fedcba9876543210"},
		{name: "missing-message", at: 2, status: 400, body: strings.Replace(plan[2].body, "<Message>A &amp; B are invalid.</Message>", "", 1)},
		{name: "lost-create-response", at: 6, lost: true},
		{name: "canceled-preservation-read", at: 7, lost: true, cancel: true},
		{name: "lost-issuance-response", at: 26, lost: true},
		{name: "cleanup-removes-unexpected-allocation", at: 34, status: 200, body: `<DeleteRoleResponse xmlns="` + queryNamespace("iam") + `"><ResponseMetadata><RequestId>` + id + `</RequestId></ResponseMetadata></DeleteRoleResponse>`, pass: true},
		{name: "cleanup-delete-rejected", at: 34, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)},
		{name: "cleanup-name-not-absent", at: 35, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)},
		{name: "cleanup-inventory-changed", at: 36, status: 200, body: strings.Replace(listBody, "id-reader", "changed-id", 1)},
	}
	for at := 2; at < 34; at += 2 {
		scenarios = append(scenarios, scenario{name: "accepted-required-input-" + strconv.Itoa(at), at: at, status: 200, body: plan[at].body},
			scenario{name: "changed-trust-after-rejection-" + strconv.Itoa(at), at: at + 1, status: 200, body: strings.Replace(listBody, *original[1].AssumeRolePolicyDocument, url.QueryEscape(trustPolicy("*")), 1)})
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
			}
			if tc.at >= 0 && tc.at < 34 {
				steps = steps[:tc.at+1]
				if tc.at >= 2 {
					steps = append(steps, cleanup...)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded required-input request")
				}
				at := index
				expected := steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("cleanup reused canceled caller context")
				}
				if index > len(steps)-3 && len(steps) >= 5 {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second {
						t.Fatal("cleanup has no bounded independent deadline")
					}
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				endpoint := "127.0.0.1:1"
				if expected.service == "sts" {
					endpoint = "127.0.0.1:2"
				}
				auth := r.Header.Get("Authorization")
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, expected.params) || r.Method != "POST" || r.URL.Host != endpoint || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/"+expected.service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != "" {
					t.Fatal("omission/empty input, endpoint, version or authenticated scope differs from independent oracle")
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
			issuer := aws.Credentials{AccessKeyID: "USER", SecretAccessKey: "synthetic-only-secret"}
			bundle := Bundle{IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2", Region: "us-east-1"}
			admin := iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return bootstrap, nil })}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			passed := checkRequiredRoleInputs(ctx, admin, client, bootstrap, issuer, bundle, original, name, trust)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong required-input acceptance, request count or restoration")
			}
		})
	}
}

func TestSessionInputBoundariesSDKWireAndPreservation(t *testing.T) {
	const account, role, other, id = "123456789012", "fixture-reader", "fixture-other", "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::" + account + ":role/peer/" + other), Path: aws.String("/peer/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root"))), MaxSessionDuration: aws.Int32(3600), Description: aws.String("")},
		{RoleName: aws.String(role), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::" + account + ":role/reader/" + role), Path: aws.String("/reader/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":user/issuer"))), MaxSessionDuration: aws.Int32(7200), Description: aws.String("original reader")},
	}
	roleXML := func(v types.Role) string {
		return fmt.Sprintf("<RoleName>%s</RoleName><RoleId>%s</RoleId><Arn>%s</Arn><Path>%s</Path><CreateDate>%s</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><MaxSessionDuration>%d</MaxSessionDuration><Description>%s</Description>", *v.RoleName, *v.RoleId, *v.Arn, *v.Path, v.CreateDate.Format(time.RFC3339), *v.AssumeRolePolicyDocument, *v.MaxSessionDuration, *v.Description)
	}

	const rootKey = "RRRRRRRRRRRRRRRRRRRR"
	const sourceKey = "UUUUUUUUUUUUUUUUUUUU"
	const heldKey = "SSSSSSSSSSSSSSSSSSSS"
	user := types.User{UserName: aws.String("issuer"), UserId: aws.String("id-issuer"), Arn: aws.String("arn:aws:iam::" + account + ":user/issuer"), Path: aws.String("/"), CreateDate: &date}
	key := &types.AccessKey{UserName: user.UserName, AccessKeyId: aws.String(sourceKey), SecretAccessKey: aws.String(strings.Repeat("u", 40)), Status: types.StatusTypeActive, CreateDate: &date}
	source := aws.Credentials{AccessKeyID: sourceKey, SecretAccessKey: *key.SecretAccessKey}
	held := aws.Credentials{AccessKeyID: heldKey, SecretAccessKey: strings.Repeat("s", 40), SessionToken: strings.Repeat("t", 40)}
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"` + *roles[1].Arn + `"}}`
	original := []knownPolicy{{"read", read}, {"second", read + "\n\n"}}
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
		duration       int32
	}
	userXML := "<UserName>issuer</UserName><UserId>id-issuer</UserId><Arn>" + *user.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
	state := []step{
		{rootKey, "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>"), 0},
		{rootKey, "ListRolePolicies", url.Values{"RoleName": {role}}, 200, response("iam", "ListRolePolicies", "<PolicyNames><member>read</member><member>second</member></PolicyNames><IsTruncated>false</IsTruncated>"), 0},
		{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"read"}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>"), 0},
		{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {"second"}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>second</PolicyName><PolicyDocument>"+url.QueryEscape(original[1].text)+"</PolicyDocument>"), 0},
		{rootKey, "ListRolePolicies", url.Values{"RoleName": {other}, "MaxItems": {"1000"}}, 200, response("iam", "ListRolePolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>"), 0},
		{heldKey, "GetRole", url.Values{"RoleName": {role}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[1])+"</Role>"), 0},
		{rootKey, "GetUser", url.Values{"UserName": {"issuer"}}, 200, response("iam", "GetUser", "<User>"+userXML+"</User>"), 0},
		{rootKey, "ListAccessKeys", url.Values{"UserName": {"issuer"}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata><member><UserName>issuer</UserName><AccessKeyId>"+sourceKey+"</AccessKeyId><Status>Active</Status><CreateDate>"+date.Format(time.RFC3339)+"</CreateDate></member></AccessKeyMetadata><IsTruncated>false</IsTruncated>"), 0},
		{rootKey, "ListUserPolicies", url.Values{"UserName": {"issuer"}}, 200, response("iam", "ListUserPolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>"), 0},
		{sourceKey, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-issuer</UserId><Arn>"+*user.Arn+"</Arn>"), 0},
		{heldKey, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-reader:retained</UserId><Arn>arn:aws:sts::"+account+":assumed-role/"+role+"/retained</Arn>"), 0},
	}
	// Literal independent positive inputs; repeated maximum name must stay fresh.
	names := []string{"a_", strings.Repeat("a", 54) + "_+=,.@-XYZ", strings.Repeat("a", 54) + "_+=,.@-XYZ"}
	external := []string{"z_", strings.Repeat("x", 1209) + "AZaz09_+=,.@:/-", ""}
	durations := []int32{3600, 900, 7200}
	fresh := []aws.Credentials{
		{AccessKeyID: strings.Repeat("F", 20), SecretAccessKey: strings.Repeat("f", 40), SessionToken: strings.Repeat("1", 43)},
		{AccessKeyID: strings.Repeat("G", 20), SecretAccessKey: strings.Repeat("g", 40), SessionToken: strings.Repeat("2", 43)},
		{AccessKeyID: strings.Repeat("H", 20), SecretAccessKey: strings.Repeat("h", 40), SessionToken: strings.Repeat("3", 43)},
	}
	plan := append([]step(nil), state...)
	issueIndices := []int{}
	for index, name := range names {
		params := url.Values{"RoleArn": {*roles[1].Arn}, "RoleSessionName": {name}}
		if index != 0 {
			params.Set("DurationSeconds", strconv.Itoa(int(durations[index])))
		}
		if index != 2 {
			params.Set("ExternalId", external[index])
		}
		c := fresh[index]
		body := response("sts", "AssumeRole", "<Credentials><AccessKeyId>"+c.AccessKeyID+"</AccessKeyId><SecretAccessKey>"+c.SecretAccessKey+"</SecretAccessKey><SessionToken>"+c.SessionToken+"</SessionToken><Expiration>dynamic-expiration</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>id-reader:"+name+"</AssumedRoleId><Arn>arn:aws:sts::"+account+":assumed-role/"+role+"/"+name+"</Arn></AssumedRoleUser><PackedPolicySize>0</PackedPolicySize>")
		issueIndices = append(issueIndices, len(plan))
		plan = append(plan, step{sourceKey, "AssumeRole", params, 200, body, durations[index]}, step{c.AccessKeyID, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-reader:"+name+"</UserId><Arn>arn:aws:sts::"+account+":assumed-role/"+role+"/"+name+"</Arn>"), 0}, step{c.AccessKeyID, "GetRole", url.Values{"RoleName": {role}}, 200, state[5].body, 0})
		plan = append(plan, state...)
	}
	type badInput struct {
		field, value, code string
		status             int
	}
	var negatives []badInput
	for _, v := range []string{"a", strings.Repeat("a", 65), "bad name", "bad/name", "éé", "a\x00"} {
		negatives = append(negatives, badInput{"RoleSessionName", v, "ValidationError", 400})
	}
	for _, v := range []string{"", "a", strings.Repeat("x", 1225), "bad value", "bad!value", "éé", "a\x00"} {
		negatives = append(negatives, badInput{"ExternalId", v, "ValidationError", 400})
	}
	for _, v := range []string{"", "899", "7201", "43201", "0", "-1", "abc", "900.0", "900 ", "999999999999999999999"} {
		negatives = append(negatives, badInput{"DurationSeconds", v, "ValidationError", 400})
	}
	for _, v := range []string{strings.Repeat("x", 19), strings.Repeat("x", 2049), "arn:aws:iam::123456789012:user/issuer", "arn:aws:iam::999999999999:role/absent", "arn:aws-cn:iam::123456789012:role/absent", "arn:aws:iam::bad:role/absent"} {
		negatives = append(negatives, badInput{"RoleArn", v, "ValidationError", 400})
	}
	for _, v := range []string{"arn:aws:iam::123456789012:role/a", "arn:aws:iam::123456789012:role/" + strings.Repeat("z", 64), "arn:aws:iam::123456789012:role/" + strings.Repeat("q", 510) + "/a"} {
		negatives = append(negatives, badInput{"RoleArn", v, "NoSuchEntity", 404})
	}
	rawIndices := map[int]bool{}
	for _, v := range negatives {
		params := url.Values{"RoleArn": {*roles[1].Arn}, "RoleSessionName": {"input-session"}, "DurationSeconds": {"900"}}
		params.Set(v.field, v.value)
		rawIndices[len(plan)] = true
		plan = append(plan, step{sourceKey, "AssumeRole", params, v.status, syntheticError(queryNamespace("sts"), "Sender", v.code, id), 0})
		plan = append(plan, state...)
	}
	normalEnd := len(plan)
	plan = append(plan, state...)
	if len(names[1]) != 64 || len(external[1]) != 1224 || normalEnd != 437 || len(plan) != 448 || len(negatives) != 32 {
		t.Fatal("independent session-boundary inventory differs")
	}
	type scenario struct {
		name               string
		at, status         int
		body, header       string
		lost, cancel, pass bool
		nilIAM, nilSTS     bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}, {name: "lost-first-issuance-response", at: issueIndices[0], lost: true}, {name: "lost-last-issuance-response", at: issueIndices[2], lost: true}}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 11 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if v.status == 200 {
			service := "iam"
			if v.action == "AssumeRole" || v.action == "GetCallerIdentity" {
				service = "sts"
			}
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace(service), "Sender", "AccessDenied", id)})
		}
		if v.status == 400 || v.status == 404 {
			scenarios = append(scenarios,
				scenario{name: "accepted-decision-" + strconv.Itoa(at), at: at, status: 200, body: response("iam", v.action, "")},
				scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: v.status, body: syntheticError(queryNamespace("sts"), "Sender", "InvalidAction", id)},
				scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 500, body: v.body},
				scenario{name: "invalid-header-" + strconv.Itoa(at), at: at, status: v.status, body: v.body, header: "invalid-header"},
				scenario{name: "overlong-message-" + strconv.Itoa(at), at: at, status: v.status, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "<Message>"+strings.Repeat("x", 1025)+"</Message>", 1)})
		}
		if rawIndices[at] {
			for _, change := range [][2]string{{queryNamespace("sts"), queryNamespace("iam")}, {"<Type>Sender</Type>", "<Type>Receiver</Type>"}, {id, "fedcba9876543210fedcba9876543210"}, {"<Message>A &amp; B are invalid.</Message>", ""}} {
				scenarios = append(scenarios, scenario{name: "raw-envelope-" + strconv.Itoa(at) + "-" + strconv.Itoa(len(scenarios)), at: at, status: v.status, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
			scenarios = append(scenarios, scenario{name: "raw-header-correlation-" + strconv.Itoa(at), at: at, status: v.status, body: v.body, header: "fedcba9876543210fedcba9876543210"})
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

		if v.action == "GetUser" {
			for field, change := range [][2]string{{"<UserName>", "<UserName>changed-"}, {"<UserId>", "<UserId>changed-"}, {"<Arn>", "<Arn>changed-"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"</UserId>", "</UserId><PasswordLastUsed>2026-10-05T00:00:00Z</PasswordLastUsed>"}} {
				scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListAccessKeys" {
			for field, change := range [][2]string{{"<UserName>", "<UserName>changed-"}, {sourceKey, "CHANGEDKEYID"}, {"<Status>Active", "<Status>Inactive"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<IsTruncated>false", "<IsTruncated>true"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}, {"<member><UserName>issuer</UserName>", "<member><UserName>changed</UserName>"}, {"</AccessKeyMetadata>", "<member><UserName>issuer</UserName></member></AccessKeyMetadata>"}} {
				scenarios = append(scenarios, scenario{name: "key-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListUserPolicies" {
			for field, change := range [][2]string{{"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false", "<IsTruncated>true"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				scenarios = append(scenarios, scenario{name: "user-policies-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "GetCallerIdentity" {
			for field, change := range [][2]string{{account, "999999999999"}, {"<UserId>", "<UserId>changed-"}, {"<Arn>", "<Arn>changed-"}} {
				scenarios = append(scenarios, scenario{name: "identity-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "AssumeRole" && v.status == 200 {
			for field, change := range [][2]string{{"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<SecretAccessKey>", "<SecretAccessKey>changed-"}, {"<SessionToken>", "<SessionToken>x</SessionToken><Unused>"}, {"dynamic-expiration", "2000-01-01T00:00:00Z"}, {"dynamic-expiration", "2100-01-01T00:00:00Z"}, {"dynamic-expiration", ""}, {"<AssumedRoleId>", "<AssumedRoleId>changed-"}, {"<Arn>", "<Arn>changed-"}, {"<PackedPolicySize>0", "<PackedPolicySize>1"}, {"</AssumedRoleUser>", "</AssumedRoleUser><SourceIdentity>unexpected</SourceIdentity>"}, {"</Credentials>", "</Credentials><SessionTokenSize>1</SessionTokenSize>"}, {"</Credentials>", "</Credentials><SessionTokenUtilization>1</SessionTokenUtilization>"}} {
				scenarios = append(scenarios, scenario{name: "session-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
	}
	for phase, at := range issueIndices {
		for field := 0; field < 3; field++ {
			c := fresh[phase]
			values := []string{c.AccessKeyID, c.SecretAccessKey, c.SessionToken}
			for prior, previous := range append([]aws.Credentials{source, held}, fresh[:phase]...) {
				replacements := []string{previous.AccessKeyID, previous.SecretAccessKey, previous.SessionToken}
				if replacements[field] == "" {
					continue
				}
				scenarios = append(scenarios, scenario{name: fmt.Sprintf("reused-credential-%d-%d-%d", phase, field, prior), at: at, status: 200, body: strings.Replace(plan[at].body, values[field], replacements[field], 1)})
			}
		}
		scenarios = append(scenarios, scenario{name: "nil-IAM-factory-" + strconv.Itoa(phase), at: at, status: 200, body: plan[at].body, nilIAM: true}, scenario{name: "nil-STS-factory-" + strconv.Itoa(phase), at: at, status: 200, body: plan[at].body, nilSTS: true})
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
					if tc.at >= 11 {
						finalStart = len(steps)
						steps = append(steps, state...)
					}
				}
				if tc.at >= normalEnd {
					steps = steps[:tc.at+1]
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded session input request")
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
				if expected.action == "GetCallerIdentity" || expected.action == "AssumeRole" {
					version, service, host = "2011-06-15", "sts", "127.0.0.1:2"
				}
				want := url.Values{"Action": {expected.action}, "Version": {version}}
				for key, values := range expected.params {
					want[key] = values
				}
				token := ""
				if expected.signer == heldKey {
					token = held.SessionToken
				}
				for _, c := range fresh {
					if expected.signer == c.AccessKeyID {
						token = c.SessionToken
					}
				}
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+expected.signer+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != token {
					t.Fatalf("request %d differs from independent session-input oracle", at)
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
				body := strings.Replace(expected.body, "dynamic-expiration", time.Now().Add(time.Duration(expected.duration)*time.Second).UTC().Truncate(time.Second).Format(time.RFC3339), 1)
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {header}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})}
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/", Region: "us-east-1"}

			config := func(c aws.Credentials) aws.Config {
				return aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}
			}
			iamSDK := func(c aws.Credentials) *iam.Client {
				return iam.NewFromConfig(config(c), func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			stsSDK := func(c aws.Credentials) *sts.Client {
				return sts.NewFromConfig(config(c), func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			}
			madeIAM, madeSTS := 0, 0
			verify := func(c aws.Credentials, phase int) {
				if phase >= len(fresh) || c != fresh[phase] {
					t.Fatal("factory did not receive actual independently expected issued credentials")
				}
			}
			makeIAM := func(c aws.Credentials) *iam.Client {
				verify(c, madeIAM)
				madeIAM++
				if tc.nilIAM && c == fresh[(tc.at-11)/14] {
					return nil
				}
				return iamSDK(c)
			}
			makeSTS := func(c aws.Credentials) *sts.Client {
				verify(c, madeSTS)
				madeSTS++
				if tc.nilSTS && c == fresh[(tc.at-11)/14] {
					return nil
				}
				return stsSDK(c)
			}
			passed := checkSessionInputBoundaries(ctx, iamSDK(aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: "synthetic-admin-secret"}), iamSDK(held), stsSDK(source), stsSDK(held), makeIAM, makeSTS, client, source, held, bundle, user, key, roles, original, "retained")
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong session-input decision result, bound or restoration")
			}
		})
	}
}

func TestSessionInputBoundariesPreflightGuards(t *testing.T) {
	for _, mode := range []string{"missing-admin", "missing-retained", "missing-issuer", "missing-identity", "missing-IAM-factory", "missing-STS-factory", "missing-client", "missing-account", "missing-retained-name", "missing-user-name", "missing-user-id", "missing-user-date", "foreign-user", "unsupported-user", "nil-key", "inactive-key", "missing-key-date", "missing-key-secret", "source-key-mismatch", "source-secret-mismatch", "source-token", "same-key", "short-held-key", "short-held-secret", "missing-held-token", "missing-role", "duplicate-role", "empty-role-name", "missing-role-id", "missing-role-date", "foreign-role", "unsupported-role", "invalid-trust", "wrong-reader-duration", "missing-policy", "wrong-first-name", "wrong-second-name", "invalid-first-policy", "invalid-second-policy", "model-overflow", "absent-ARN-collision"} {
		t.Run(mode, func(t *testing.T) {
			const account = "123456789012"
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			user := types.User{UserName: aws.String("issuer"), UserId: aws.String("id-issuer"), Arn: aws.String("arn:aws:iam::" + account + ":user/issuer"), Path: aws.String("/"), CreateDate: &date}
			key := &types.AccessKey{UserName: user.UserName, AccessKeyId: aws.String(strings.Repeat("U", 20)), SecretAccessKey: aws.String(strings.Repeat("u", 40)), Status: types.StatusTypeActive, CreateDate: &date}
			source := aws.Credentials{AccessKeyID: *key.AccessKeyId, SecretAccessKey: *key.SecretAccessKey}
			held := aws.Credentials{AccessKeyID: strings.Repeat("S", 20), SecretAccessKey: strings.Repeat("s", 40), SessionToken: strings.Repeat("t", 40)}
			known := func(name, id, trust string, duration int32) types.Role {
				return types.Role{RoleName: aws.String(name), RoleId: aws.String(id), Arn: aws.String("arn:aws:iam::" + account + ":role/" + name), Path: aws.String("/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(duration)}
			}
			roles := []types.Role{known("other", "id-other", trustPolicy("arn:aws:iam::"+account+":root"), 3600), known("reader", "id-reader", trustPolicy(*user.Arn), 7200)}
			read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"` + *roles[1].Arn + `"}}`
			original := []knownPolicy{{"read", read}, {"second", read + "\n\n"}}
			bundle := Bundle{Account: account, Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
			retainedName := "retained"
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid preflight reached network")
				return nil, context.Canceled
			})}
			config := func(c aws.Credentials) aws.Config {
				return aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}
			}
			makeIAM := func(c aws.Credentials) *iam.Client {
				return iam.NewFromConfig(config(c), func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			makeSTS := func(c aws.Credentials) *sts.Client {
				return sts.NewFromConfig(config(c), func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			}
			admin, retained := makeIAM(aws.Credentials{AccessKeyID: strings.Repeat("R", 20), SecretAccessKey: "synthetic-admin-secret"}), makeIAM(held)
			issuer, identity := makeSTS(source), makeSTS(held)
			switch mode {
			case "missing-admin":
				admin = nil
			case "missing-retained":
				retained = nil
			case "missing-issuer":
				issuer = nil
			case "missing-identity":
				identity = nil
			case "missing-IAM-factory":
				makeIAM = nil
			case "missing-STS-factory":
				makeSTS = nil
			case "missing-client":
				client = nil
			case "missing-account":
				bundle.Account = ""
			case "missing-retained-name":
				retainedName = ""
			case "missing-user-name":
				user.UserName = nil
			case "missing-user-id":
				user.UserId = nil
			case "missing-user-date":
				user.CreateDate = nil
			case "foreign-user":
				user.Arn = aws.String("arn:aws:iam::999999999999:user/issuer")
			case "unsupported-user":
				user.PasswordLastUsed = &date
			case "nil-key":
				key = nil
			case "inactive-key":
				key.Status = types.StatusTypeInactive
			case "missing-key-date":
				key.CreateDate = nil
			case "missing-key-secret":
				key.SecretAccessKey = nil
			case "source-key-mismatch":
				source.AccessKeyID = strings.Repeat("X", 20)
			case "source-secret-mismatch":
				source.SecretAccessKey = strings.Repeat("x", 40)
			case "source-token":
				source.SessionToken = "unexpected"
			case "same-key":
				held.AccessKeyID = source.AccessKeyID
			case "short-held-key":
				held.AccessKeyID = "short"
			case "short-held-secret":
				held.SecretAccessKey = "short"
			case "missing-held-token":
				held.SessionToken = ""
			case "missing-role":
				roles = roles[:1]
			case "duplicate-role":
				roles[0] = roles[1]
			case "empty-role-name":
				roles[0].RoleName = nil
			case "missing-role-id":
				roles[0].RoleId = nil
			case "missing-role-date":
				roles[1].CreateDate = nil
			case "foreign-role":
				roles[0].Arn = aws.String("arn:aws:iam::999999999999:role/other")
			case "unsupported-role":
				roles[0].Tags = []types.Tag{{Key: aws.String("unexpected"), Value: aws.String("value")}}
			case "invalid-trust":
				roles[1].AssumeRolePolicyDocument = aws.String(url.QueryEscape(trustPolicy("arn:aws:iam::" + account + ":root")))
			case "wrong-reader-duration":
				roles[1].MaxSessionDuration = aws.Int32(3600)
			case "missing-policy":
				original = original[:1]
			case "wrong-first-name":
				original[0].name = "other"
			case "wrong-second-name":
				original[1].name = "other"
			case "invalid-first-policy":
				original[0].text = "null"
			case "invalid-second-policy":
				original[1].text = "null"
			case "model-overflow":
				original[1].text = strings.Repeat(" ", 131073) + read
			case "absent-ARN-collision":
				roles[0] = known("a", "id-other", trustPolicy("arn:aws:iam::"+account+":root"), 3600)
			}
			if checkSessionInputBoundaries(context.Background(), admin, retained, issuer, identity, makeIAM, makeSTS, client, source, held, bundle, user, key, roles, original, retainedName) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}
