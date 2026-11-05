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

func TestUserPolicyDocumentLifecycleSDKSequenceAndCleanup(t *testing.T) {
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

	const owned = "document-input"
	// Independent documents: literal input characters, escaped Unicode metadata,
	// and an exactly 131072-character valid policy with whitespace padding.
	documents := []string{
		"\t\r\n " + `{"Id":" ~` + string([]rune{0x7f, 0x80, 0xe9, 0xff}) + `<>&",` + read[1:] + "\r\n\t",
		`{"Id":"\u0100\ud83d\ude00",` + read[1:],
	}
	// Three Latin-1 code points take two UTF-8 bytes each.
	documents = append(documents, strings.Repeat(" ", 131072-len(documents[0])+3)+documents[0])
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, policy := range names {
			body += "<member>" + policy + "</member>"
		}
		return step{rootKey, "ListUserPolicies", url.Values{"UserName": {name}}, 200, response("iam", "ListUserPolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(text string) step {
		return step{rootKey, "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {owned}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>"+owned+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action string) step {
		return step{rootKey, action, url.Values{"UserName": {name}, "PolicyName": {owned}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(text string) step {
		return step{rootKey, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {owned}, "PolicyDocument": {text}}, 200, response("iam", "PutUserPolicy", "")}
	}
	remove := step{rootKey, "DeleteUserPolicy", url.Values{"UserName": {name}, "PolicyName": {owned}}, 200, response("iam", "DeleteUserPolicy", "")}
	plan := append([]step{state[6], state[2]}, state...)
	plan = append(plan, absent("GetUserPolicy"))
	for _, document := range documents {
		plan = append(plan, put(document), state[0], state[1], state[2], list(owned, "read"), get(document))
		plan = append(plan, state[4:]...)
		plan = append(plan, remove, absent("GetUserPolicy"))
		plan = append(plan, state...)
	}
	cleanup := append([]step{absent("DeleteUserPolicy"), absent("GetUserPolicy")}, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 97 || len(documents[2]) != 131075 {
		t.Fatal("wrong independent lifecycle/document bound")
	}
	type scenario struct {
		name                    string
		at, status              int
		body, header            string
		lost, cancel, committed bool
		pass                    bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true},
		{name: "preexisting", at: 12, status: 200, body: get(documents[0]).body},
		{name: "lost-committed-write", at: 13, lost: true, committed: true},
		{name: "deleted-still-readable", at: 26, status: 200, body: get(documents[0]).body},
		{name: "bad-absence-status", at: 12, status: 400, body: plan[12].body},
		{name: "bad-absence-code", at: 12, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{name: "bad-absence-metadata", at: 12, status: 404, body: plan[12].body, header: "invalid-header"},
	}
	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 13 {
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
		if plan[at].action == "ListUsers" || plan[at].action == "GetUser" {
			for field, change := range [][2]string{{"id-user", "changed-id"}, {*users[1].Arn, "changed-arn"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<UserName>" + name + "</UserName>", "<UserName>changed</UserName>"}} {
				scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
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
	for at := 85; at < 87; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetUserPolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(documents[2]).body})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			finalStart := 85
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 85 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 13 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 87 {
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
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2", Region: "us-east-1"}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			passed := checkUserPolicyDocumentLifecycle(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, bundle, users, keys, read)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUserPolicyDocumentPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-user", "missing-key", "nil-key", "duplicate-keys", "inactive-key", "missing-secret", "missing-date", "missing-client", "missing-admin", "missing-user-client", "invalid-json", "existing-id", "over-limit-original", "nonobject", "invalid-utf8", "near-limit-original", "escaped-limit-original"} {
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
			if checkUserPolicyDocumentInputs(context.Background(), admin, user, client, bootstrap, bundle, users, keys, read) ||
				checkUserPolicyDocumentRejections(context.Background(), admin, user, client, bootstrap, bundle, users, keys, read) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}

func TestUserPolicyGrammarSDKSequenceAndCleanup(t *testing.T) {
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
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iam:GetUser","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"` + *users[1].Arn + `"}}`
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

	const owned = "grammar-input"
	// Literal fixtures are independent of the production document generator.
	entry := `{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}`
	document := func(entries ...string) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.Join(entries, ",") + `]}`
	}
	object := `{"Version":"2012-10-17","Statement":` + entry + `}`
	space := "\t\r\n " + document(entry, entry) + "\n\t "
	valid := []string{object,
		`{"Version":"2012-10-17","Id":"arrays","Statement":{"Sid":"one","Effect":"Deny","Action":["IAM:PUTUSERPOLICY","iam:DeleteUserPolicy"],"Resource":["*","*"]}}`,
		document(entry, entry), space}
	invalid := []string{`{"Version":"2012-10-17","Statement":[]}`,
		`{"Unknown":true,"Version":"2012-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Version":"2012-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Condition":{},"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","NotAction":"iam:PutUserPolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","NotResource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Principal":{"AWS":"*"},"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":["iam:PutUserPolicy",null],"Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":["*",0]}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:Get*","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"arn:aws:iam::` + account + `:user/*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"deny","Action":"iam:PutUserPolicy","Resource":"*"}}`,
		`{"Version":"2008-10-17","Statement":` + entry + `}`,
		`{"Version":"2012-10-17","Statement":{"Sid":null,"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`,
		`{"Id":null,"Version":"2012-10-17","Statement":` + entry + `}`}
	if len(valid) != 4 || len(invalid) != 16 {
		t.Fatal("wrong independent grammar inventory")
	}
	for _, text := range append(append([]string(nil), valid...), invalid...) {
		if len(read)+len(text) >= 2048 {
			t.Fatal("grammar fixture overlaps aggregate quota")
		}
	}
	list := func(names ...string) step {
		body := "<PolicyNames>"
		for _, policy := range names {
			body += "<member>" + policy + "</member>"
		}
		return step{rootKey, "ListUserPolicies", url.Values{"UserName": {name}}, 200, response("iam", "ListUserPolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
	}
	get := func(text string) step {
		return step{rootKey, "GetUserPolicy", url.Values{"UserName": {name}, "PolicyName": {owned}}, 200, response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>"+owned+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	absent := func(action string) step {
		return step{rootKey, action, url.Values{"UserName": {name}, "PolicyName": {owned}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(text string) step {
		return step{rootKey, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {owned}, "PolicyDocument": {text}}, 200, response("iam", "PutUserPolicy", "")}
	}
	remove := step{rootKey, "DeleteUserPolicy", url.Values{"UserName": {name}, "PolicyName": {owned}}, 200, response("iam", "DeleteUserPolicy", "")}
	current := func(text string) []step {
		out := []step{state[0], state[1], state[2], list(owned, "read"), get(text)}
		return append(out, state[4:]...)
	}
	plan := append([]step{state[6], state[2]}, state...)
	plan = append(plan, absent("GetUserPolicy"))
	for _, text := range valid {
		plan = append(plan, put(text))
		plan = append(plan, current(text)...)
	}
	rawIndices := []int{}
	for _, text := range invalid {
		for _, signer := range []string{rootKey, firstKey} {
			code, status := "MalformedPolicyDocument", 400
			if signer == firstKey {
				code, status = "AccessDenied", 403
			}
			rawIndices = append(rawIndices, len(plan))
			plan = append(plan, step{signer, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {owned}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
			plan = append(plan, current(space)...)
		}
	}
	cleanup := append([]step{remove, absent("GetUserPolicy")}, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 457 {
		t.Fatal("wrong independent grammar request bound")
	}
	type scenario struct {
		name                    string
		at, status              int
		body, header            string
		lost, cancel, committed bool
		pass                    bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true},
		{name: "preexisting", at: 12, status: 200, body: get(valid[0]).body},
		{name: "lost-committed-first-write", at: 13, lost: true, committed: true},
		{name: "lost-committed-final-replacement", at: 49, lost: true, committed: true},
		{name: "cleanup-still-readable", at: 446, status: 200, body: get(space).body},
	}

	for at := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 13 {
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
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>grammar-input</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(plan[at].body, change[0], change[1], 1)
				if body != plan[at].body {
					scenarios = append(scenarios, scenario{name: "collection-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if plan[at].action == "ListUsers" || plan[at].action == "GetUser" {
			for index, known := range users {
				for field, change := range [][2]string{{*known.UserId, "changed-id"}, {*known.Arn, "changed-arn"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<UserName>" + *known.UserName + "</UserName>", "<UserName>changed</UserName>"}, {"</UserId>", "</UserId><PasswordLastUsed>2026-10-05T00:00:00Z</PasswordLastUsed>"}} {
					body := strings.Replace(plan[at].body, userXML(known), strings.Replace(userXML(known), change[0], change[1], 1), 1)
					if body != plan[at].body {
						scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
		}
		if plan[at].action == "ListAccessKeys" {
			for field, change := range [][2]string{{"<Status>Active", "<Status>Inactive"}, {"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<UserName>", "<UserName>changed-"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {secondDate.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {rootDate.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {secondKey, "CHANGEDSECONDKEYID"}, {"<IsTruncated>false", "<IsTruncated>true"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				// The bootstrap snapshot establishes its date; test invalidity here, not a different valid date.
				if at == 1 && change[0] == rootDate.Format(time.RFC3339) {
					change[1] = "0001-01-01T00:00:00Z"
				}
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
	for _, at := range rawIndices {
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
	for at := 445; at < 447; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetUserPolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(space).body})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			steps := append([]step(nil), plan...)
			finalStart := 445
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 445 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 13 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 447 {
					steps = steps[:tc.at+1]
				}
				if tc.at == 13 && !tc.committed {
					steps[finalStart] = absent("DeleteUserPolicy")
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
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(auth, "Credential="+expected.signer+"/") || !strings.Contains(auth, "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != "" {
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
			bundle := Bundle{Account: account, IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/", Region: "us-east-1"}
			sdk := func(key string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			passed := checkUserPolicyGrammar(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, bundle, users, keys, read)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUserPolicyGrammarPreflightGuards(t *testing.T) {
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
			if checkUserPolicyGrammar(context.Background(), admin, user, client, bootstrap, bundle, users, keys, read) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}

func TestUserArrayAuthorizationSDKSequenceAndRestoration(t *testing.T) {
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
		{firstKey, "GetCallerIdentity", url.Values{}, 200, identityBody},
		{secondKey, "GetCallerIdentity", url.Values{}, 200, identityBody},
	}
	// Literal documents and decisions, independent of the production constructor.
	root, own := *users[0].Arn, *users[1].Arn
	allow := `{"Effect":"Allow","Action":["IAM:GETUSER","iam:ListAccessKeys"],"Resource":["` + root + `","` + own + `"]}`
	selective := `{"Effect":"Deny","Action":"iam:GetUser","Resource":"` + own + `"}`
	allDeny := `{"Effect":"Deny","Action":["IAM:GETUSER","iam:ListAccessKeys"],"Resource":["` + root + `","` + own + `"]}`
	wrap := func(entry string) string { return `{"Version":"2012-10-17","Statement":` + entry + `}` }
	type decision struct {
		action  string
		target  int
		allowed bool
	}
	both := []decision{{"GetUser", 0, true}, {"GetUser", 1, true}, {"ListAccessKeys", 0, true}, {"ListAccessKeys", 1, true}, {"GetUser", -1, false}, {"GetUserPolicy", 1, false}}
	selectiveDecisions := []decision{{"GetUser", 0, true}, {"GetUser", 1, false}, {"ListAccessKeys", 0, true}, {"ListAccessKeys", 1, true}}
	denied := []decision{{"GetUser", 0, false}, {"GetUser", 1, false}, {"ListAccessKeys", 0, false}, {"ListAccessKeys", 1, false}}
	phases := []struct {
		text      string
		decisions []decision
	}{
		{wrap(allow), both},
		{wrap(`{"Effect":"Allow","Action":["IAM:LISTACCESSKEYS","iam:GetUser"],"Resource":["` + own + `","` + root + `"]}`), both},
		{wrap(`{"Effect":"Allow","Action":["iam:GetUser"],"Resource":["` + root + `"]}`), []decision{{"GetUser", 0, true}, {"GetUser", 1, false}, {"ListAccessKeys", 0, false}, {"ListAccessKeys", 1, false}}},
		{wrap(`{"Effect":"Allow","Action":["iam:GetUser","iam:ListAccessKeys"],"Resource":["` + own + `"]}`), []decision{{"GetUser", 1, true}, {"ListAccessKeys", 1, true}, {"GetUser", 0, false}, {"ListAccessKeys", 0, false}}},
		{wrap("[" + allow + "," + selective + "]"), selectiveDecisions},
		{wrap("[" + selective + "," + allow + "]"), selectiveDecisions},
		{wrap("[" + allow + "," + allDeny + "]"), denied},
		{wrap(`[{"Effect":"Deny","Action":["IAM:LISTACCESSKEYS","iam:GetUser"],"Resource":["` + own + `","` + root + `"]},` + allow + `]`), denied},
	}
	put := func(text string) step {
		return step{rootKey, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {"read"}, "PolicyDocument": {text}}, 200, response("iam", "PutUserPolicy", "")}
	}
	current := func(text string) []step {
		steps := append([]step(nil), state...)
		steps[4].body = response("iam", "GetUserPolicy", "<UserName>"+name+"</UserName><PolicyName>read</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")
		return steps
	}
	plan := append([]step{state[6], state[2]}, state...)
	putIndices := []int{}
	rawIndices := map[int]bool{}
	allowedCount, deniedCount := 0, 0
	for _, phase := range phases {
		if len(phase.text) > 2048 {
			t.Fatal("independent decision fixture overlaps quota")
		}
		putIndices = append(putIndices, len(plan))
		plan = append(plan, put(phase.text))
		plan = append(plan, current(phase.text)...)
		for _, want := range phase.decisions {
			target := "array-absent"
			if want.target >= 0 {
				target = *users[want.target].UserName
			}
			params := url.Values{"UserName": {target}}
			if want.action == "GetUserPolicy" {
				params.Set("PolicyName", "read")
			}
			if want.allowed {
				allowedCount++
				body := ""
				if want.action == "GetUser" {
					body = response("iam", "GetUser", "<User>"+userXML(users[want.target])+"</User>")
				} else if want.target == 0 {
					body = state[2].body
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
			plan = append(plan, current(phase.text)...)
		}
	}
	normalEnd := len(plan)
	accessRestored := []step{
		{firstKey, "GetUser", url.Values{}, 200, response("iam", "GetUser", "<User>"+userXML(users[1])+"</User>")},
		{firstKey, "ListAccessKeys", url.Values{}, 200, state[1].body},
	}
	cleanup := append([]step{put(read)}, state...)
	cleanup = append(cleanup, accessRestored...)
	plan = append(plan, cleanup...)
	if normalEnd != 470 || len(plan) != 482 || allowedCount != 17 || deniedCount != 19 || len(putIndices) != 8 || len(rawIndices) != 19 {
		t.Fatalf("wrong independent identity array inventory: normal=%d total=%d allow=%d deny=%d phases=%d raw=%d", normalEnd, len(plan), allowedCount, deniedCount, len(putIndices), len(rawIndices))
	}
	type scenario struct {
		name               string
		at, status         int
		body, header       string
		lost, cancel, pass bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}, {name: "lost-first-committed-write", at: putIndices[0], lost: true}, {name: "lost-last-committed-write", at: putIndices[7], lost: true}}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 11 {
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
		if v.action == "GetUserPolicy" {
			for field, change := range [][2]string{{"<UserName>", "<UserName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}} {
				scenarios = append(scenarios, scenario{name: "policy-text-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
			}
		}
		if v.action == "ListUserPolicies" {
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>bootstrap-admin</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				body := strings.Replace(v.body, change[0], change[1], 1)
				if body != v.body {
					scenarios = append(scenarios, scenario{name: "policy-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if v.action == "ListUsers" || v.action == "GetUser" {
			for index, known := range users {
				for field, change := range [][2]string{{*known.UserName, "changed-name"}, {*known.UserId, "changed-id"}, {*known.Arn, "changed-arn"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"</UserId>", "</UserId><PasswordLastUsed>2026-10-05T00:00:00Z</PasswordLastUsed>"}} {
					body := strings.Replace(v.body, userXML(known), strings.Replace(userXML(known), change[0], change[1], 1), 1)
					if body != v.body {
						scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(index) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
			if v.action == "ListUsers" {
				for field, change := range [][2]string{{"<member>" + userXML(users[0]) + "</member>", ""}, {"</Users>", "<member>" + userXML(users[0]) + "</member></Users>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
					scenarios = append(scenarios, scenario{name: "user-list-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(v.body, change[0], change[1], 1)})
				}
			}
		}
		if v.action == "ListAccessKeys" {
			for field, change := range [][2]string{{"<Status>Active", "<Status>Inactive"}, {"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<UserName>", "<UserName>changed-"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {secondDate.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {rootDate.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {secondKey, "CHANGEDSECONDKEYID"}, {"<IsTruncated>false", "<IsTruncated>true"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}, {"<AccessKeyMetadata>", "<AccessKeyMetadata>" + metadata(name, firstKey, date)}} {
				if at == 1 && change[0] == rootDate.Format(time.RFC3339) {
					change[1] = "0001-01-01T00:00:00Z"
				}
				body := strings.Replace(v.body, change[0], change[1], 1)
				if body != v.body {
					scenarios = append(scenarios, scenario{name: "key-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
				}
			}
		}
		if v.action == "GetCallerIdentity" {
			for field, change := range [][2]string{{account, "999999999999"}, {"id-user", "changed-id"}, {*users[1].Arn, "changed-arn"}} {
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
					if tc.at >= 11 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				}
				if tc.at > normalEnd && tc.at < normalEnd+10 {
					steps = append(steps[:tc.at+1], accessRestored...)
				}
				// The final user/key access attempts are independent cleanup stages.
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded user array request")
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
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+expected.signer+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != "" {
					t.Fatalf("request %d differs from independent identity-array oracle", at)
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
					return aws.Credentials{AccessKeyID: key, SecretAccessKey: "synthetic-only-secret"}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			}
			passed := checkUserArrayAuthorization(ctx, sdk(rootKey), sdk(firstKey), client, aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: "synthetic-only-secret"}, bundle, users, keys, read)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong user-array decision result, bound or restoration")
			}
		})
	}
}

func TestUserArrayAuthorizationPreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-user", "missing-key", "nil-key", "duplicate-keys", "inactive-key", "missing-secret", "missing-date", "missing-client", "missing-admin", "missing-user-client", "invalid-json", "over-limit-original", "nonobject", "invalid-utf8", "near-limit-original", "escaped-limit-original", "whitespace-model-room", "no-quota-room", "empty-user", "duplicate-users", "missing-bootstrap-key", "missing-bootstrap-secret", "second-key-is-bootstrap", "above-range", "bootstrap-token", "empty-second-user-id", "foreign-user-arn", "unsupported-user", "missing-user-date", "absent-name-collision", "missing-account", "noncanonical-read", "fixture-quota-room"} {
		t.Run(mode, func(t *testing.T) {
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			knownUser := func(name, id string) types.User {
				return types.User{UserName: aws.String(name), UserId: aws.String(id), Arn: aws.String("arn:aws:iam::123456789012:user/" + name), Path: aws.String("/"), CreateDate: &date}
			}
			users := []types.User{knownUser("bootstrap", "id-bootstrap"), knownUser("probe-user", "id-user")}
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
			canonical := func(arn string) string {
				return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iAm:gEtUsEr","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"` + arn + `"}}`
			}
			read := canonical(*users[1].Arn)
			switch mode {
			case "bootstrap-token":
				bootstrap.SessionToken = "unexpected"
			case "empty-second-user-id":
				users[1].UserId = nil
			case "foreign-user-arn":
				users[1].Arn = aws.String("arn:aws:iam::999999999999:user/probe-user")
			case "unsupported-user":
				users[0].PasswordLastUsed = &date
			case "missing-user-date":
				users[0].CreateDate = nil
			case "absent-name-collision":
				users[0] = knownUser("array-absent", "id-other")
			case "missing-account":
			case "noncanonical-read":
				read = strings.Replace(read, "iAm:gEtUsEr", "iam:GetUser", 1)
			case "fixture-quota-room":
				users[1].Path = aws.String("/" + strings.Repeat("x", 1500) + "/")
				users[1].Arn = aws.String("arn:aws:iam::123456789012:user" + *users[1].Path + *users[1].UserName)
				read = canonical(*users[1].Arn)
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
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2"}
			if mode == "missing-account" {
				bundle.Account = ""
			}
			if checkUserArrayAuthorization(context.Background(), admin, user, client, bootstrap, bundle, users, keys, read) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}
