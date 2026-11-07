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

func TestRequiredUserPolicyInputsWireAndPreservation(t *testing.T) {
	const account, name, id, userKey = "123456789012", "probe-user", "0123456789abcdef0123456789abcdef", "UUUUUUUUUUUUUUUUUUUU"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	knownUser := func(name, userID string) types.User {
		return types.User{UserName: aws.String(name), UserId: aws.String(userID), Arn: aws.String("arn:aws:iam::" + account + ":user/" + name), Path: aws.String("/"), CreateDate: &date}
	}
	users := []types.User{knownUser("bootstrap", "id-bootstrap"), knownUser(name, "id-user")}
	userXML := func(v types.User) string {
		return "<UserName>" + *v.UserName + "</UserName><UserId>" + *v.UserId + "</UserId><Arn>" + *v.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
	}
	key := &types.AccessKey{UserName: aws.String(name), AccessKeyId: aws.String(userKey), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date}
	deny := strings.Replace(identityPolicy("iam:GetUser", "*"), `"Allow"`, `"Deny"`, 1)
	read := identityPolicy("iam:GetUser", *users[1].Arn)
	original := []knownPolicy{{"deny", deny}, {"read", read}}
	bootstrapText := identityPolicy("iam:GetUser", "*")
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	state := []step{
		{"ADMIN", "ListUsers", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListUsers", "<Users><member>"+userXML(users[0])+"</member><member>"+userXML(users[1])+"</member></Users><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "ListAccessKeys", url.Values{"UserName": {name}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata><member><UserName>"+name+"</UserName><AccessKeyId>"+userKey+"</AccessKeyId><Status>Active</Status><CreateDate>"+date.Format(time.RFC3339)+"</CreateDate></member></AccessKeyMetadata><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "ListUserPolicies", url.Values{"UserName": {name}}, 200, response("iam", "ListUserPolicies", "<PolicyNames><member>deny</member><member>read</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {"deny"}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>deny</PolicyName><PolicyDocument>"+url.QueryEscape(deny)+"</PolicyDocument>")},
		{"ADMIN", "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {"read"}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{"ADMIN", "ListUserPolicies", url.Values{"UserName": {"bootstrap"}}, 200, response("iam", "ListUserPolicies", "<PolicyNames><member>bootstrap-admin</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{"ADMIN", "GetUserPolicy", url.Values{"UserName": {"bootstrap"}, "PolicyName": {"bootstrap-admin"}}, 200, response("iam", "GetUserPolicy", "<UserName>bootstrap</UserName><PolicyName>bootstrap-admin</PolicyName><PolicyDocument>"+url.QueryEscape(bootstrapText)+"</PolicyDocument>")},
		{userKey, "GetUser", url.Values{}, 403, syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)},
		{userKey, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-user</UserId><Arn>"+*users[1].Arn+"</Arn>")},
	}
	snapshot := state[6]
	plan := append([]step{snapshot}, state...)
	// Independent field inventory, with deny as the known replacement/deletion target.
	inputs := []struct {
		action, field string
		remaining     url.Values
	}{
		{"PutUserPolicy", "UserName", url.Values{"PolicyName": {"deny"}, "PolicyDocument": {deny}}},
		{"PutUserPolicy", "PolicyName", url.Values{"UserName": {name}, "PolicyDocument": {deny}}},
		{"PutUserPolicy", "PolicyDocument", url.Values{"UserName": {name}, "PolicyName": {"deny"}}},
		{"GetUserPolicy", "UserName", url.Values{"PolicyName": {"deny"}}},
		{"GetUserPolicy", "PolicyName", url.Values{"UserName": {name}}},
		{"ListUserPolicies", "UserName", url.Values{}},
		{"DeleteUserPolicy", "UserName", url.Values{"PolicyName": {"deny"}}},
		{"DeleteUserPolicy", "PolicyName", url.Values{"UserName": {name}}},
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
	if len(plan) != 179 {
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
		{name: "snapshot-wrong-user", at: 0, status: 200, body: strings.Replace(snapshot.body, "<UserName>bootstrap</UserName>", "<UserName>foreign</UserName>", 1)},
		{name: "snapshot-wrong-policy", at: 0, status: 200, body: strings.Replace(snapshot.body, "<PolicyName>bootstrap-admin</PolicyName>", "<PolicyName>foreign</PolicyName>", 1)},
		{name: "snapshot-invalid-json", at: 0, status: 200, body: strings.Replace(snapshot.body, url.QueryEscape(bootstrapText), "not-json", 1)},
		{name: "wrong-code", at: 10, status: 400, body: syntheticError(queryNamespace("iam"), "Sender", "MalformedPolicyDocument", id)},
		{name: "wrong-status", at: 10, status: 403, body: validation},
		{name: "wrong-namespace", at: 10, status: 400, body: syntheticError(queryNamespace("sts"), "Sender", "ValidationError", id)},
		{name: "uncorrelated-id", at: 10, status: 400, body: validation, header: "fedcba9876543210fedcba9876543210"},
		{name: "missing-message", at: 10, status: 400, body: strings.Replace(validation, "<Message>A &amp; B are invalid.</Message>", "", 1)},
		{name: "lost-put-response", at: 50, lost: true},
		{name: "canceled-document-read", at: 54, lost: true, cancel: true},
		{name: "lost-delete-response", at: 130, lost: true},
	}
	corrupt := []string{
		strings.Replace(state[0].body, "id-user", "changed-id", 1),
		strings.Replace(state[1].body, "<Status>Active", "<Status>Inactive", 1),
		strings.Replace(state[2].body, "<member>read</member>", "", 1),
		strings.Replace(state[3].body, url.QueryEscape(deny), url.QueryEscape(read), 1),
		strings.Replace(state[4].body, url.QueryEscape(read), url.QueryEscape(read+"\n"), 1),
		strings.Replace(state[5].body, "<member>bootstrap-admin</member>", "<member>extra</member>", 1),
		strings.Replace(state[6].body, url.QueryEscape(bootstrapText), url.QueryEscape(bootstrapText+"\n"), 1),
		response("iam", "GetUser", "<User>"+userXML(users[1])+"</User>"),
		strings.Replace(state[8].body, account, "999999999999", 1),
	}
	for i, body := range corrupt {
		scenarios = append(scenarios, scenario{name: "baseline-property-" + strconv.Itoa(i), at: 1 + i, status: 200, body: body}, scenario{name: "final-property-" + strconv.Itoa(i), at: 170 + i, status: 200, body: body})
	}
	for negative := 0; negative < 16; negative++ {
		at := 10 + negative*10
		scenarios = append(scenarios, scenario{name: "accepted-input-" + strconv.Itoa(negative), at: at, status: 200, body: validation})
		for i, body := range corrupt {
			scenarios = append(scenarios, scenario{name: "preservation-" + strconv.Itoa(negative) + "-" + strconv.Itoa(i), at: at + 1 + i, status: 200, body: body})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				steps = steps[:tc.at+1]
				if tc.at >= 10 && tc.at < 170 {
					steps = append(steps, state...)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected/unbounded required-user-policy request")
				}
				at := index
				expected := steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("final verification reused canceled caller context")
				}
				if (tc.at < 0 || tc.at >= 10) && tc.at < 170 && at >= len(steps)-9 {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second {
						t.Fatal("final verification lacks independent bounded deadline")
					}
				}
				service, version, host := "iam", "2010-05-08", "127.0.0.1:1"
				if expected.action == "GetCallerIdentity" {
					service, version, host = "sts", "2011-06-15", "127.0.0.1:2"
				}
				data, err := io.ReadAll(r.Body)
				params, parseErr := url.ParseQuery(string(data))
				want := url.Values{"Action": {expected.action}, "Version": {version}}
				for key, values := range expected.params {
					want[key] = values
				}
				auth := r.Header.Get("Authorization")
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != "" {
					t.Fatal("required-field parameters, endpoint/version or authenticated scope differ from independent oracle")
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
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2", Region: "us-east-1"}
			config := func(key string) aws.Config {
				return aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
				})}
			}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(config(key), func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			identity := sts.NewFromConfig(config(userKey), func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			passed := checkRequiredUserPolicyInputs(ctx, sdk("ADMIN"), sdk(userKey), identity, client, bootstrap, bundle, users, key, original)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong required-user-policy result, verification bound or finalization")
			}
		})
	}
}
