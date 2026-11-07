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

func TestUserPolicyNameLifecycleSDKSequenceAndCleanup(t *testing.T) {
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
	minimum := "_"
	maximum := strings.Repeat("zz", 59) + "_+=,.@-A09"
	if len(maximum) != 128 {
		t.Fatal("wrong independent maximum policy fixture")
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

	temporaryText := read + "\n"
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
	put := func(policy string) step {
		return step{rootKey, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}, "PolicyDocument": {temporaryText}}, 200, response("iam", "PutUserPolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}}, 200, response("iam", "DeleteUserPolicy", "")}
	}
	// Independent sorted collections and exact request plan; snapshots are public.
	withMinimum := append([]step{state[0], state[1], state[2], list(minimum, "read"), get(minimum, temporaryText)}, state[4:]...)
	withMaximum := append([]step{state[0], state[1], state[2], list("read", maximum), state[4], get(maximum, temporaryText)}, state[5:]...)
	plan := append([]step{state[6], state[2]}, state...)
	plan = append(plan, absent("GetUserPolicy", minimum), absent("GetUserPolicy", maximum), put(minimum))
	plan = append(plan, withMinimum...)
	plan = append(plan, remove(minimum), absent("GetUserPolicy", minimum))
	plan = append(plan, state...)
	plan = append(plan, put(maximum))
	plan = append(plan, withMaximum...)
	plan = append(plan, remove(maximum), absent("GetUserPolicy", maximum))
	plan = append(plan, state...)
	cleanup := []step{absent("DeleteUserPolicy", minimum), absent("GetUserPolicy", minimum), absent("DeleteUserPolicy", maximum), absent("GetUserPolicy", maximum)}
	cleanup = append(cleanup, state...)
	plan = append(plan, cleanup...)
	if len(plan) != 76 {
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
		{name: "minimum-preexisting", at: 12, status: 200, body: get(minimum, temporaryText).body},
		{name: "maximum-preexisting", at: 13, status: 200, body: get(maximum, temporaryText).body},
		{name: "lost-committed-write", at: 14, lost: true, committed: true},
		{name: "deleted-minimum-still-readable", at: 27, status: 200, body: get(minimum, temporaryText).body},
		{name: "deleted-maximum-still-readable", at: 51, status: 200, body: get(maximum, temporaryText).body},
		{name: "bad-absence-status", at: 12, status: 400, body: plan[12].body},
		{name: "bad-absence-code", at: 13, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{name: "bad-absence-metadata", at: 13, status: 404, body: plan[13].body, header: "invalid-header"},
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
	for at := 62; at < 66; at++ {
		scenarios = append(scenarios, scenario{name: "cleanup-failed-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		if plan[at].action == "GetUserPolicy" {
			scenarios = append(scenarios, scenario{name: "cleanup-persistent-" + strconv.Itoa(at), at: at, status: 200, body: get(plan[at].params.Get("PolicyName"), temporaryText).body})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			finalStart := 62
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < 62 {
					steps = steps[:tc.at+1]
					finalStart = -1
					if tc.at >= 14 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				} else if tc.at >= 66 {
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
			passed := checkUserPolicyNameLifecycle(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, bundle, users, keys, read)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong lifecycle result, bound or cleanup")
			}
		})
	}
}

func TestUserPolicyNamePreflightGuards(t *testing.T) {
	for _, mode := range []string{"same-signer", "missing-user", "missing-key", "nil-key", "duplicate-keys", "inactive-key", "missing-secret", "missing-date", "missing-client", "missing-admin", "missing-user-client"} {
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
			switch mode {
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
			if checkUserPolicyNameBounds(context.Background(), admin, user, client, bootstrap, bundle, users, keys, "synthetic-read") ||
				checkUserPolicyNameRejections(context.Background(), admin, user, client, bootstrap, bundle, users, keys, "synthetic-read") {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}
