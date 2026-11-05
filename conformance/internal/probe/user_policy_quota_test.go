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

func TestUserPolicyQuotaSDKSequenceAndCleanup(t *testing.T) {
	const account, name, id = "123456789012", "probe-user", "0123456789abcdef0123456789abcdef"
	const rootKey, firstKey, secondKey = "RRRRRRRRRRRRRRRRRRRR", "AAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBB"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	secondDate, rootDate := date.Add(time.Second), date.Add(-time.Minute)
	knownUser := func(name, userID string) types.User {
		return types.User{UserName: aws.String(name), UserId: aws.String(userID), Arn: aws.String("arn:aws:iam::" + account + ":user/" + name), Path: aws.String("/"), CreateDate: &date}
	}
	users := []types.User{knownUser("bootstrap", "id-bootstrap"), knownUser(name, "id-user")}
	userXML := func(v types.User) string {
		return "<UserName>" + *v.UserName + "</UserName><UserId>" + *v.UserId + "</UserId><Arn>" + *v.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
	}
	keys := []*types.AccessKey{
		{UserName: aws.String(name), AccessKeyId: aws.String(firstKey), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date},
		{UserName: aws.String(name), AccessKeyId: aws.String(secondKey), SecretAccessKey: aws.String(strings.Repeat("t", 40)), Status: types.StatusTypeActive, CreateDate: &secondDate},
	}
	read := identityPolicy("iam:GetUser", *users[1].Arn)
	bootstrapText := identityPolicy("iam:GetUser", "*")
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	metadata := func(user, key string, created time.Time) string {
		return "<member><UserName>" + user + "</UserName><AccessKeyId>" + key + "</AccessKeyId><Status>Active</Status><CreateDate>" + created.Format(time.RFC3339) + "</CreateDate></member>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	identityBody := response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-user</UserId><Arn>"+*users[1].Arn+"</Arn>")
	state := []step{
		{rootKey, "ListUsers", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListUsers", "<Users><member>"+userXML(users[0])+"</member><member>"+userXML(users[1])+"</member></Users><IsTruncated>false</IsTruncated>")},
		{rootKey, "ListAccessKeys", url.Values{"UserName": {name}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata>"+metadata(name, firstKey, date)+metadata(name, secondKey, secondDate)+"</AccessKeyMetadata><IsTruncated>false</IsTruncated>")},
		{rootKey, "ListAccessKeys", url.Values{"UserName": {"bootstrap"}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata>"+metadata("bootstrap", rootKey, rootDate)+"</AccessKeyMetadata><IsTruncated>false</IsTruncated>")},
		{rootKey, "ListUserPolicies", url.Values{"UserName": {name}}, 200, response("iam", "ListUserPolicies", "<PolicyNames><member>read</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{rootKey, "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {"read"}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{rootKey, "ListUserPolicies", url.Values{"UserName": {"bootstrap"}}, 200, response("iam", "ListUserPolicies", "<PolicyNames><member>bootstrap-admin</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{rootKey, "GetUserPolicy", url.Values{"UserName": {"bootstrap"}, "PolicyName": {"bootstrap-admin"}}, 200, response("iam", "GetUserPolicy", "<UserName>bootstrap</UserName><PolicyName>bootstrap-admin</PolicyName><PolicyDocument>"+url.QueryEscape(bootstrapText)+"</PolicyDocument>")},
		{firstKey, "GetUser", url.Values{}, 200, response("iam", "GetUser", "<User>"+userXML(users[1])+"</User>")},
		{firstKey, "GetCallerIdentity", url.Values{}, 200, identityBody},
		{secondKey, "GetCallerIdentity", url.Values{}, 200, identityBody},
	}

	const owned, spill = "quota-input", "quota-spill"
	// Compact ASCII original and a literal Latin-1 Id provide an independent
	// aggregate-character/UTF-8-byte oracle, never the production counter.
	padding := 2048 - 2*len(read) - 8
	withID := func(n int) string { return `{"Id":"` + strings.Repeat("é", n) + `",` + read[1:] }
	near, at, over := withID(padding-1), withID(padding), withID(padding+1)
	space := "\t\r\n " + at + "\n\t "
	if len(at) <= 2048 || padding < 1 {
		t.Fatal("bad independent aggregate character/byte fixture")
	}
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, policy := range names {
			body += "<member>" + policy + "</member>"
		}
		return step{rootKey, "ListUserPolicies", url.Values{"UserName": {name}}, 200, response("iam", "ListUserPolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(policy, text string) step {
		return step{rootKey, "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>"+policy+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action, policy string) step {
		return step{rootKey, action, url.Values{"UserName": {name}, "PolicyName": {policy}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(policy, text string) step {
		return step{rootKey, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}, "PolicyDocument": {text}}, 200, response("iam", "PutUserPolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}}, 200, response("iam", "DeleteUserPolicy", "")}
	}
	current := func(policy, text string) []step {
		out := append([]step(nil), state[:3]...)
		out = append(out, list(policy, "read"), get(policy, text))
		return append(out, state[4:]...)
	}
	plan := append([]step{state[6], state[2]}, state...)
	plan = append(plan, absent("GetUserPolicy", owned), absent("GetUserPolicy", spill))
	control := func(policy, text string, reads []step) {
		for _, signer := range []string{rootKey, firstKey} {
			code, status := "LimitExceeded", 409
			if signer == firstKey {
				code, status = "AccessDenied", 403
			}
			plan = append(plan, step{signer, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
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
	plan = append(plan, remove(owned), absent("GetUserPolicy", owned))
	plan = append(plan, state...)
	plan = append(plan, put(spill, at))
	plan = append(plan, current(spill, at)...)
	plan = append(plan, remove(spill), absent("GetUserPolicy", spill))
	plan = append(plan, state...)
	cleanup := []step{absent("DeleteUserPolicy", owned), absent("GetUserPolicy", owned), absent("DeleteUserPolicy", spill), absent("GetUserPolicy", spill)}
	cleanup = append(cleanup, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 182 {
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
		{name: "preexisting-first", at: 12, status: 200, body: get(owned, near).body},
		{name: "preexisting-second", at: 13, status: 200, body: get(spill, near).body},
		{name: "lost-committed-first-write", at: 36, lost: true, committedPolicy: owned},
		{name: "accepted-committed-rejection", at: 14, status: 200, body: response("iam", "PutUserPolicy", ""), committedPolicy: owned},
		{name: "lost-committed-spill-write", at: 144, lost: true, committedPolicy: spill},
		{name: "deleted-still-readable", at: 133, status: 200, body: get(owned, space).body},
		{name: "spill-deleted-still-readable", at: 157, status: 200, body: get(spill, at).body},
	}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 14 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if plan[at].status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if plan[at].action == "GetUserPolicy" && plan[at].status == 200 {
			for field, change := range [][2]string{{"<UserName>", "<UserName>wrong-"}, {"<PolicyName>", "<PolicyName>wrong-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "document-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		if plan[at].action == "ListUserPolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if (at < 12 || at >= 172 || at >= 37 && at < 48) && (plan[at].action == "ListUsers" || plan[at].action == "GetUser") {
			for field, change := range [][2]string{{"id-user", "changed-id"}, {*users[1].Arn, "changed-arn"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<UserName>" + name + "</UserName>", "<UserName>changed</UserName>"}} {
				scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		if (at < 12 || at >= 172 || at >= 37 && at < 48) && plan[at].action == "ListAccessKeys" {
			for field, change := range [][2]string{{"<Status>Active", "<Status>Inactive"}, {"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<UserName>", "<UserName>changed-"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<IsTruncated>false", "<IsTruncated>true"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "key-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if (at < 12 || at >= 172 || at >= 37 && at < 48) && plan[at].action == "GetCallerIdentity" {
			for field, change := range [][2]string{{account, "999999999999"}, {"id-user", "changed-id"}, {*users[1].Arn, "changed-arn"}} {
				scenarios = append(scenarios, scenario{name: "identity-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
	}
	for _, at := range []int{14, 25, 84, 96, 108, 120} {
		for _, bad := range []struct {
			label        string
			status       int
			body, header string
		}{
			{"accepted", 200, response("iam", "PutUserPolicy", ""), ""},
			{"wrong-code", plan[at].status, syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id), ""},
			{"wrong-status", 400, plan[at].body, ""},
			{"wrong-namespace", plan[at].status, strings.Replace(plan[at].body, queryNamespace("iam"), queryNamespace("sts"), 1), ""},
			{"uncorrelated-id", plan[at].status, plan[at].body, "fedcba9876543210fedcba9876543210"},
			{"missing-message", plan[at].status, strings.Replace(plan[at].body, "<Message>A &amp; B are invalid.</Message>", "", 1), ""},
		} {
			scenarios = append(scenarios, scenario{name: bad.label + "-" + strconv.Itoa(at), at: at, status: bad.status, body: bad.body, header: bad.header})
		}
	}
	for at := 168; at < 172; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetUserPolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(plan[at].params.Get("PolicyName"), space).body})
		}
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 168
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 168 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 14 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 172 {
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
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			passed := checkUserPolicyQuota(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, bundle, users, keys, read)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUserPolicyQuotaPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-user", "missing-key", "nil-key", "duplicate-keys", "inactive-key", "missing-secret", "missing-date", "missing-client", "missing-admin", "missing-user-client", "invalid-json", "existing-id", "over-limit-original", "nonobject", "invalid-utf8", "near-limit-original", "escaped-limit-original", "whitespace-model-room", "no-quota-room"} {
		t.Run(mode, func(t *testing.T) {
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			users := []types.User{{UserName: aws.String("bootstrap")}, {UserName: aws.String("probe-user")}}
			keys := []*types.AccessKey{
				{UserName: users[1].UserName, AccessKeyId: aws.String(strings.Repeat("A", 20)), SecretAccessKey: aws.String(strings.Repeat("s", 40)), CreateDate: &date, Status: types.StatusTypeActive},
				{UserName: users[1].UserName, AccessKeyId: aws.String(strings.Repeat("B", 20)), SecretAccessKey: aws.String(strings.Repeat("t", 40)), CreateDate: &date, Status: types.StatusTypeActive},
			}
			bootstrap := aws.Credentials{AccessKeyID: strings.Repeat("R", 20), SecretAccessKey: "synthetic-only-secret"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid preflight reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
					})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			}
			admin, user := sdk(bootstrap.AccessKeyID), sdk(*keys[0].AccessKeyId)
			read := `{"Version":"2012-10-17","Statement":{}}`
			switch mode {
			case "invalid-json":
				read = "not-json"
			case "existing-id":
				read = `{"Id":"original","Version":"2012-10-17","Statement":{}}`
			case "over-limit-original":
				read = `{"Id2":"` + strings.Repeat("x", 131073) + `"}`
			case "nonobject":
				read = "null"
			case "escaped-limit-original":
				read = `{"Pad":"` + strings.Repeat("x", 131047-len(`{"Pad":""}`)) + `"}`
			case "near-limit-original":
				read = `{"Pad":"` + strings.Repeat("x", 131072-len(`{"Pad":""}`)) + `"}`
			case "whitespace-model-room":
				read = "{" + strings.Repeat(" ", 131072-len(read)) + read[1:]
			case "no-quota-room":
				read = `{"Pad":"` + strings.Repeat("x", 1012) + `"}`
			case "invalid-utf8":
				read = "{\xff}"
			case "same-signer":
				bootstrap.AccessKeyID = *keys[0].AccessKeyId
			case "missing-user":
				users = users[:1]
			case "missing-key":
				keys = keys[:1]
			case "nil-key":
				keys[0] = nil
			case "duplicate-keys":
				keys[1].AccessKeyId = keys[0].AccessKeyId
			case "inactive-key":
				keys[1].Status = types.StatusTypeInactive
			case "missing-secret":
				keys[1].SecretAccessKey = nil
			case "missing-date":
				keys[1].CreateDate = nil
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-user-client":
				user = nil
			}
			bundle := Bundle{Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2"}
			if checkUserPolicyQuota(context.Background(), admin, user, client, bootstrap, bundle, users, keys, read) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}

func TestUserPolicyCountSDKSequenceAndCleanup(t *testing.T) {
	const account, name, id = "123456789012", "probe-user", "0123456789abcdef0123456789abcdef"
	const rootKey, firstKey, secondKey = "RRRRRRRRRRRRRRRRRRRR", "AAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBB"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	secondDate, rootDate := date.Add(time.Second), date.Add(-time.Minute)
	knownUser := func(name, userID string) types.User {
		return types.User{UserName: aws.String(name), UserId: aws.String(userID), Arn: aws.String("arn:aws:iam::" + account + ":user/" + name), Path: aws.String("/"), CreateDate: &date}
	}
	users := []types.User{knownUser("bootstrap", "id-bootstrap"), knownUser(name, "id-user")}
	userXML := func(v types.User) string {
		return "<UserName>" + *v.UserName + "</UserName><UserId>" + *v.UserId + "</UserId><Arn>" + *v.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
	}
	keys := []*types.AccessKey{
		{UserName: aws.String(name), AccessKeyId: aws.String(firstKey), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date},
		{UserName: aws.String(name), AccessKeyId: aws.String(secondKey), SecretAccessKey: aws.String(strings.Repeat("t", 40)), Status: types.StatusTypeActive, CreateDate: &secondDate},
	}
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iAm:gEtUsEr","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"` + *users[1].Arn + `"}}`
	temporary := `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`
	bootstrapText := identityPolicy("iam:GetUser", "*")
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	metadata := func(user, key string, created time.Time) string {
		return "<member><UserName>" + user + "</UserName><AccessKeyId>" + key + "</AccessKeyId><Status>Active</Status><CreateDate>" + created.Format(time.RFC3339) + "</CreateDate></member>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	identityBody := response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-user</UserId><Arn>"+*users[1].Arn+"</Arn>")
	state := []step{
		{rootKey, "ListUsers", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListUsers", "<Users><member>"+userXML(users[0])+"</member><member>"+userXML(users[1])+"</member></Users><IsTruncated>false</IsTruncated>")},
		{rootKey, "ListAccessKeys", url.Values{"UserName": {name}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata>"+metadata(name, firstKey, date)+metadata(name, secondKey, secondDate)+"</AccessKeyMetadata><IsTruncated>false</IsTruncated>")},
		{rootKey, "ListAccessKeys", url.Values{"UserName": {"bootstrap"}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata>"+metadata("bootstrap", rootKey, rootDate)+"</AccessKeyMetadata><IsTruncated>false</IsTruncated>")},
		{rootKey, "ListUserPolicies", url.Values{"UserName": {name}}, 200, response("iam", "ListUserPolicies", "<PolicyNames><member>read</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{rootKey, "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {"read"}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(read)+"</PolicyDocument>")},
		{rootKey, "ListUserPolicies", url.Values{"UserName": {"bootstrap"}}, 200, response("iam", "ListUserPolicies", "<PolicyNames><member>bootstrap-admin</member></PolicyNames><IsTruncated>false</IsTruncated>")},
		{rootKey, "GetUserPolicy", url.Values{"UserName": {"bootstrap"}, "PolicyName": {"bootstrap-admin"}}, 200, response("iam", "GetUserPolicy", "<UserName>bootstrap</UserName><PolicyName>bootstrap-admin</PolicyName><PolicyDocument>"+url.QueryEscape(bootstrapText)+"</PolicyDocument>")},
		{firstKey, "GetUser", url.Values{}, 200, response("iam", "GetUser", "<User>"+userXML(users[1])+"</User>")},
		{firstKey, "GetCallerIdentity", url.Values{}, 200, identityBody},
		{secondKey, "GetCallerIdentity", url.Values{}, 200, identityBody},
	}

	names := []string{"count-00", "count-01", "count-02", "count-03", "count-04", "count-05", "count-06", "count-07", "count-08", "count-09"}
	const owned, spill = "count-00", "count-09"
	space := "\t\r\n " + temporary + "\n\t "
	// Every proposed allowance, including an eleventh, fits the aggregate quota.
	if len(read)+10*len(temporary) > 2048 {
		t.Fatal("independent fixture cannot isolate policy count")
	}
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, policy := range names {
			body += "<member>" + policy + "</member>"
		}
		return step{rootKey, "ListUserPolicies", url.Values{"UserName": {name}}, 200, response("iam", "ListUserPolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(policy, text string) step {
		return step{rootKey, "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>"+policy+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action, policy string) step {
		return step{rootKey, action, url.Values{"UserName": {name}, "PolicyName": {policy}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(policy, text string) step {
		return step{rootKey, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}, "PolicyDocument": {text}}, 200, response("iam", "PutUserPolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}}, 200, response("iam", "DeleteUserPolicy", "")}
	}
	live := map[string]string{}
	current := func() []step {
		ordered := []string{}
		for _, policy := range names {
			if _, ok := live[policy]; ok {
				ordered = append(ordered, policy)
			}
		}
		out := append([]step(nil), state[:3]...)
		out = append(out, list(append(ordered, "read")...))
		for _, policy := range ordered {
			out = append(out, get(policy, live[policy]))
		}
		return append(out, state[4:]...)
	}
	plan := append([]step{state[6], state[2]}, state...)
	for _, policy := range names {
		plan = append(plan, absent("GetUserPolicy", policy))
	}
	appendPut := func(policy, text string) {
		plan = append(plan, put(policy, text))
		live[policy] = text
		plan = append(plan, current()...)
	}
	for _, policy := range names[:9] {
		appendPut(policy, temporary)
	}
	appendPut(owned, temporary)
	appendPut(owned, space)
	for _, text := range []string{temporary, "0"} {
		for _, signer := range []string{rootKey, firstKey} {
			code, status := "LimitExceeded", 409
			if text == "0" {
				code, status = "MalformedPolicyDocument", 400
			}
			if signer == firstKey {
				code, status = "AccessDenied", 403
			}
			plan = append(plan, step{signer, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {spill}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
			plan = append(plan, current()...)
		}
	}
	plan = append(plan, remove(owned), absent("GetUserPolicy", owned))
	delete(live, owned)
	plan = append(plan, current()...)
	appendPut(spill, temporary)
	var cleanup []step
	for _, policy := range names {
		if _, ok := live[policy]; ok {
			cleanup = append(cleanup, remove(policy))
		} else {
			cleanup = append(cleanup, absent("DeleteUserPolicy", policy))
		}
		cleanup = append(cleanup, absent("GetUserPolicy", policy))
	}
	cleanup = append(cleanup, state...)
	normalEnd := len(plan)
	plan = append(plan, cleanup...)
	if normalEnd != 326 || len(plan) != 356 {
		t.Fatal("wrong independent policy-count request bound")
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
		{name: "lost-committed-first-write", at: 22, lost: true, committedPolicy: owned},
		{name: "lost-committed-final-fill", at: 146, lost: true, committedPolicy: names[8]},
		{name: "accepted-committed-overflow", at: 206, status: 200, body: response("iam", "PutUserPolicy", ""), committedPolicy: spill},
		{name: "lost-committed-reclaimed-slot", at: 306, lost: true, committedPolicy: spill},
		{name: "deleted-still-readable", at: 287, status: 200, body: get(owned, space).body},
	}
	for i, policy := range names {
		scenarios = append(scenarios, scenario{name: "preexisting-" + policy, at: 12 + i, status: 200, body: get(policy, temporary).body})
	}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 22 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if plan[at].status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if plan[at].action == "GetUserPolicy" && plan[at].status == 200 {
			for field, change := range [][2]string{{"<UserName>", "<UserName>wrong-"}, {"<PolicyName>", "<PolicyName>wrong-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "document-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		if plan[at].action == "ListUserPolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>count-00</member>", ""}, {"<member>count-08</member>", ""}, {"<member>count-09</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if plan[at].action == "ListUsers" || plan[at].action == "GetUser" {
			for index, known := range users {
				for field, change := range [][2]string{{*known.UserName, "changed-name"}, {*known.UserId, "changed-id"}, {*known.Arn, "changed-arn"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}} {
					body := strings.Replace(plan[at].body, userXML(known), strings.Replace(userXML(known), change[0], change[1], 1), 1)
					if body != plan[at].body {
						scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
		}

		if plan[at].action == "ListAccessKeys" {
			for field, change := range [][2]string{{"<Status>Active", "<Status>Inactive"}, {"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<UserName>", "<UserName>changed-"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<IsTruncated>false", "<IsTruncated>true"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "key-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if plan[at].action == "GetCallerIdentity" {
			for field, change := range [][2]string{{account, "999999999999"}, {"id-user", "changed-id"}, {*users[1].Arn, "changed-arn"}} {
				scenarios = append(scenarios, scenario{name: "identity-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
	}
	for _, at := range []int{206, 226, 246, 266} {
		for _, bad := range []struct {
			label        string
			status       int
			body, header string
		}{
			{"accepted", 200, response("iam", "PutUserPolicy", ""), ""},
			{"wrong-code", plan[at].status, syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id), ""},
			{"wrong-status", 500, plan[at].body, ""},
			{"wrong-namespace", plan[at].status, strings.Replace(plan[at].body, queryNamespace("iam"), queryNamespace("sts"), 1), ""},
			{"uncorrelated-id", plan[at].status, plan[at].body, "fedcba9876543210fedcba9876543210"},
			{"missing-message", plan[at].status, strings.Replace(plan[at].body, "<Message>A &amp; B are invalid.</Message>", "", 1), ""},
		} {
			scenarios = append(scenarios, scenario{name: bad.label + "-" + strconv.Itoa(at), at: at, status: bad.status, body: bad.body, header: bad.header})
		}
	}
	for at := 326; at < 346; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetUserPolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(plan[at].params.Get("PolicyName"), space).body})
		}
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 326
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 326 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 22 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 346 {
					steps = steps[:tc.at+1]
				}
				if finalStart >= 0 && tc.at < normalEnd {
					// Simulate only independently planned writes before the failed call.
					present := map[string]bool{}
					for index, v := range plan[:tc.at+1] {
						if v.status != 200 || index == tc.at && (tc.lost || tc.status != 200) {
							continue
						}
						if v.action == "PutUserPolicy" {
							present[v.params.Get("PolicyName")] = true
						}
						if v.action == "DeleteUserPolicy" {
							delete(present, v.params.Get("PolicyName"))
						}
					}
					if tc.committedPolicy != "" {
						present[tc.committedPolicy] = true
					}
					for i, policy := range names {
						if present[policy] {
							steps[finalStart+2*i] = remove(policy)
						} else {
							steps[finalStart+2*i] = absent("DeleteUserPolicy", policy)
						}
					}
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
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			passed := checkUserPolicyCount(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, bundle, users, keys, read)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUserPolicyCountPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-user", "missing-key", "nil-key", "duplicate-keys", "inactive-key", "missing-secret", "missing-date", "missing-client", "missing-admin", "missing-user-client", "invalid-json", "over-limit-original", "nonobject", "invalid-utf8", "near-limit-original", "escaped-limit-original", "whitespace-model-room", "no-quota-room", "empty-user", "duplicate-users", "missing-bootstrap-key", "missing-bootstrap-secret", "second-key-is-bootstrap", "above-range"} {
		t.Run(mode, func(t *testing.T) {
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			users := []types.User{{UserName: aws.String("bootstrap")}, {UserName: aws.String("probe-user")}}
			keys := []*types.AccessKey{
				{UserName: users[1].UserName, AccessKeyId: aws.String(strings.Repeat("A", 20)), SecretAccessKey: aws.String(strings.Repeat("s", 40)), CreateDate: &date, Status: types.StatusTypeActive},
				{UserName: users[1].UserName, AccessKeyId: aws.String(strings.Repeat("B", 20)), SecretAccessKey: aws.String(strings.Repeat("t", 40)), CreateDate: &date, Status: types.StatusTypeActive},
			}
			bootstrap := aws.Credentials{AccessKeyID: strings.Repeat("R", 20), SecretAccessKey: "synthetic-only-secret"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid preflight reached transport before ownership")
				return nil, context.Canceled
			})}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
					})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			}
			admin, user := sdk(bootstrap.AccessKeyID), sdk(*keys[0].AccessKeyId)
			read := `{"Version":"2012-10-17","Statement":{}}`
			switch mode {
			case "invalid-json":
				read = "not-json"
			case "over-limit-original":
				read = `{"Id2":"` + strings.Repeat("x", 131073) + `"}`
			case "nonobject":
				read = "null"
			case "escaped-limit-original":
				read = `{"Pad":"` + strings.Repeat("x", 131047-len(`{"Pad":""}`)) + `"}`
			case "near-limit-original":
				read = `{"Pad":"` + strings.Repeat("x", 131072-len(`{"Pad":""}`)) + `"}`
			case "whitespace-model-room":
				read = "{" + strings.Repeat(" ", 131073-len(read)) + read[1:]
			case "no-quota-room":
				read = `{"Pad":"` + strings.Repeat("x", 2048) + `"}`
			case "invalid-utf8":
				read = "{\xff}"
			case "empty-user":
				users[1].UserName = aws.String("")
			case "duplicate-users":
				users[0].UserName = aws.String("PROBE-USER")
			case "missing-bootstrap-key":
				bootstrap.AccessKeyID = ""
			case "missing-bootstrap-secret":
				bootstrap.SecretAccessKey = ""
			case "second-key-is-bootstrap":
				bootstrap.AccessKeyID = *keys[1].AccessKeyId
			case "above-range":
				read = `{"Pad":"☃"}`
			case "same-signer":
				bootstrap.AccessKeyID = *keys[0].AccessKeyId
			case "missing-user":
				users = users[:1]
			case "missing-key":
				keys = keys[:1]
			case "nil-key":
				keys[0] = nil
			case "duplicate-keys":
				keys[1].AccessKeyId = keys[0].AccessKeyId
			case "inactive-key":
				keys[1].Status = types.StatusTypeInactive
			case "missing-secret":
				keys[1].SecretAccessKey = nil
			case "missing-date":
				keys[1].CreateDate = nil
			case "missing-client":
				client = nil
			case "missing-admin":
				admin = nil
			case "missing-user-client":
				user = nil
			}
			bundle := Bundle{Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2"}
			if checkUserPolicyCount(context.Background(), admin, user, client, bootstrap, bundle, users, keys, read) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}
