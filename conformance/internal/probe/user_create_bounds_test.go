// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func TestUserCreateBoundsSDKSequenceAndCleanup(t *testing.T) {
	const account, base, requestID = "123456789012", "fixture-user", "0123456789abcdef0123456789abcdef"
	const signer = "RRRRRRRRRRRRRRRRRRRR"
	maxName := base + strings.Repeat("AA", 21) + "_+=,.@-A09"
	maxPath := "/" + strings.Repeat("xxx", 167) + "!~+,&<>\"'/"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	user := func(name, path, id string) types.User {
		return types.User{UserName: aws.String(name), Path: aws.String(path), UserId: aws.String(id), Arn: aws.String("arn:aws:iam::" + account + ":user" + path + name), CreateDate: &date}
	}
	original := []types.User{user("bootstrap", "/", "id-root"), user(base, "/lab/", "id-base")}
	defaults, explicit, maximum := user("_", "/", "id-default"), user("_", "/", "id-explicit"), user(maxName, maxPath, "id-maximum")
	escape := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;").Replace
	userXML := func(v types.User) string {
		return "<UserName>" + escape(*v.UserName) + "</UserName><UserId>" + escape(*v.UserId) + "</UserId><Path>" + escape(*v.Path) + "</Path><Arn>" + escape(*v.Arn) + "</Arn><CreateDate>2026-10-05T00:00:00Z</CreateDate>"
	}
	response := func(action, body string) string {
		if body != "" {
			body = "<" + action + "Result>" + body + "</" + action + "Result>"
		}
		return "<" + action + `Response xmlns="` + queryNamespace("iam") + `">` + body + "<ResponseMetadata><RequestId>" + requestID + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	page := func(want []types.User) string {
		body := "<Users>"
		for _, v := range want {
			body += "<member>" + userXML(v) + "</member>"
		}
		return response("ListUsers", body+"</Users><IsTruncated>false</IsTruncated>")
	}
	type step struct {
		action string
		params url.Values
		status int
		body   string
	}
	missing := syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", requestID)
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", requestID)
	list := func(want []types.User) step {
		return step{"ListUsers", url.Values{"MaxItems": {"1000"}}, 200, page(want)}
	}
	absent := func(name string) step { return step{"GetUser", url.Values{"UserName": {name}}, 404, missing} }
	get := func(name string, v types.User) step {
		return step{"GetUser", url.Values{"UserName": {name}}, 200, response("GetUser", "<User>"+userXML(v)+"</User>")}
	}
	create := func(v types.User, explicitPath bool) step {
		params := url.Values{"UserName": {*v.UserName}}
		if explicitPath {
			params.Set("Path", *v.Path)
		}
		return step{"CreateUser", params, 200, response("CreateUser", "<User>"+userXML(v)+"</User>")}
	}
	deleted := func(name string) step {
		return step{"DeleteUser", url.Values{"UserName": {name}}, 200, response("DeleteUser", "")}
	}
	baseList := list(original)
	plan := []step{baseList, absent("_"), absent(maxName)}
	for i, v := range []types.User{defaults, explicit} {
		plan = append(plan, create(v, i == 1), get("_", v), list([]types.User{v, original[0], original[1]}), deleted("_"), absent("_"), baseList)
	}
	var rejected []int
	for _, invalid := range []string{"", strings.Repeat("zzzzz", 13), "bad name", "bad!name", "é"} {
		rejected = append(rejected, len(plan))
		plan = append(plan, step{"CreateUser", url.Values{"UserName": {invalid}}, 400, validation}, baseList)
	}
	for _, invalid := range []string{"", "no-leading/", "/unterminated", "/space /", "/\x1f/", "/\x7f/", "/é/", "/" + strings.Repeat("x", 511) + "/"} {
		rejected = append(rejected, len(plan))
		plan = append(plan, step{"CreateUser", url.Values{"UserName": {"_"}, "Path": {invalid}}, 400, validation}, absent("_"), baseList)
	}
	all := []types.User{original[0], original[1], maximum}
	plan = append(plan, create(maximum, true), get(strings.ToUpper(maxName), maximum), list(all))
	for _, filtered := range []struct {
		prefix string
		want   []types.User
	}{
		{"/", all}, {maxPath, []types.User{maximum}}, {maxPath[:511], []types.User{maximum}},
		{"/" + strings.Repeat("z", 511), nil}, {"/\x7f", nil},
	} {
		plan = append(plan, step{"ListUsers", url.Values{"PathPrefix": {filtered.prefix}, "MaxItems": {"1000"}}, 200, page(filtered.want)})
	}
	for _, invalid := range []string{"", "no-leading", "/ ", "/\x1f", "/\u0080", "/é", "/" + strings.Repeat("xx", 256)} {
		rejected = append(rejected, len(plan))
		plan = append(plan, step{"ListUsers", url.Values{"PathPrefix": {invalid}}, 400, validation}, list(all))
	}
	cleanup := []step{
		{"DeleteUser", url.Values{"UserName": {"_"}}, 404, missing}, absent("_"), deleted(maxName), absent(maxName), baseList,
	}
	finalStart := len(plan)
	plan = append(plan, cleanup...)
	if finalStart != 71 || len(plan) != 76 || len(rejected) != 20 || len(maxName) != 64 || len(maxPath) != 512 {
		t.Fatal("wrong independent input/request bounds")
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
		{name: "preexisting-short-name", at: 1, status: 200, body: get("_", defaults).body},
		{name: "preexisting-max-name", at: 2, status: 200, body: get(maxName, maximum).body},
		{name: "default-path-wrong", at: 3, status: 200, body: strings.Replace(plan[3].body, "<Path>/</Path>", "<Path>/wrong/</Path>", 1)},
		{name: "default-id-reused", at: 3, status: 200, body: strings.Replace(plan[3].body, "id-default", "id-base", 1)},
		{name: "explicit-id-reused", at: 9, status: 200, body: strings.Replace(plan[9].body, "id-explicit", "id-default", 1)},
		{name: "maximum-id-reused", at: 49, status: 200, body: strings.Replace(plan[49].body, "id-maximum", "id-explicit", 1)},
		{name: "maximum-name-trimmed", at: 49, status: 200, body: strings.Replace(plan[49].body, escape(maxName), escape(maxName[:63]), 1)},
		{name: "maximum-path-trimmed", at: 49, status: 200, body: strings.Replace(plan[49].body, escape(maxPath), escape(maxPath[:511]), 1)},
		{name: "maximum-date-not-utc", at: 49, status: 200, body: strings.Replace(plan[49].body, date.Format(time.RFC3339), date.In(time.FixedZone("synthetic", 3600)).Format(time.RFC3339), 1)},
		{name: "cleanup-short-delete-failed", at: 71, status: 409, body: syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", requestID)},
		{name: "cleanup-short-still-present", at: 72, status: 200, body: get("_", defaults).body},
		{name: "cleanup-max-delete-failed", at: 73, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", requestID)},
		{name: "cleanup-max-still-present", at: 74, status: 200, body: get(maxName, maximum).body},
		{name: "cleanup-already-absent", at: 73, status: 404, body: missing, pass: true},
		{name: "cleanup-original-changed", at: 75, status: 200, body: strings.Replace(baseList.body, "id-base", "changed-id", 1)},
	}
	for i, expected := range plan[:finalStart] {
		scenarios = append(scenarios, scenario{name: "lost-response-" + strconv.Itoa(i), at: i, lost: true})
		if i >= 3 {
			scenarios = append(scenarios, scenario{name: "canceled-response-" + strconv.Itoa(i), at: i, lost: true, cancel: true})
		}
		if expected.action == "ListUsers" && expected.status == 200 {
			scenarios = append(scenarios, scenario{name: "inventory-marker-" + strconv.Itoa(i), at: i, status: 200, body: strings.Replace(expected.body, "</ListUsersResult>", "<Marker>unexpected</Marker></ListUsersResult>", 1)})
			if strings.Contains(expected.body, "id-base") {
				scenarios = append(scenarios, scenario{name: "original-fields-" + strconv.Itoa(i), at: i, status: 200, body: strings.Replace(expected.body, "id-base", "changed-id", 1)})
			}
		}
		if expected.action == "GetUser" && expected.status == 200 {
			scenarios = append(scenarios, scenario{name: "read-fields-" + strconv.Itoa(i), at: i, status: 200, body: strings.Replace(expected.body, "<UserId>", "<UserId>changed-", 1)})
		}
		if expected.status == 200 && strings.Contains(expected.body, "<Path>"+escape(maxPath)+"</Path>") {
			scenarios = append(scenarios, scenario{name: "maximum-path-fields-" + strconv.Itoa(i), at: i, status: 200, body: strings.Replace(expected.body, "<Path>"+escape(maxPath)+"</Path>", "<Path>"+escape(maxPath[:511])+"</Path>", 1)})
		}
		if expected.action == "GetUser" && expected.status == 404 && i >= 3 {
			scenarios = append(scenarios, scenario{name: "unexpected-allocation-" + strconv.Itoa(i), at: i, status: 200, body: get("_", defaults).body})
		}
	}
	for _, at := range rejected {
		scenarios = append(scenarios,
			scenario{name: "accepted-input-" + strconv.Itoa(at), at: at, status: 200, body: validation},
			scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: 400, body: syntheticError(queryNamespace("iam"), "Sender", "MalformedPolicyDocument", requestID)},
			scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 403, body: validation},
			scenario{name: "invalid-header-id-" + strconv.Itoa(at), at: at, status: 400, body: validation, header: "invalid-request-id"})
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				if tc.at < finalStart {
					steps = steps[:tc.at+1]
					if tc.at >= 3 {
						final := append([]step(nil), cleanup...)
						if tc.at >= 3 && tc.at <= 6 || tc.at >= 9 && tc.at <= 12 {
							final[0] = deleted("_")
						}
						if tc.at < 49 {
							final[2].status, final[2].body = 404, missing
						}
						steps = append(steps, final...)
					}
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected/unbounded user-boundary request")
				}
				at, expected := index, steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("cleanup reused canceled caller context")
				}
				if (tc.at < 0 || tc.at >= 3) && at >= len(steps)-5 {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second {
						t.Fatal("cleanup lacks fresh bounded deadline")
					}
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal("cannot read SDK request")
				}
				values, err := url.ParseQuery(string(data))
				if err != nil || r.Method != "POST" || r.URL.Host != "127.0.0.1:1" || r.URL.Path != "/" || values.Get("Action") != expected.action || values.Get("Version") != "2010-05-08" || len(values) != len(expected.params)+2 {
					t.Fatal("wrong method/endpoint/operation/request inventory")
				}
				for key, want := range expected.params {
					if len(values[key]) != 1 || values.Get(key) != want[0] {
						t.Fatal("SDK failed to forward exact name/path/prefix/omission")
					}
				}
				if !strings.Contains(r.Header.Get("Authorization"), "Credential="+signer+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/iam/aws4_request") || r.Header.Get("X-Amz-Security-Token") != "" {
					t.Fatal("wrong signing credentials/scope/token")
				}
				if tc.lost && at == tc.at {
					if tc.cancel {
						cancel()
						return nil, context.Canceled
					}
					return nil, context.DeadlineExceeded
				}
				header := requestID
				if at == tc.at && tc.header != "" {
					header = tc.header
				}
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {header}}, Body: io.NopCloser(strings.NewReader(expected.body)), Request: r}, nil
			})}
			sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: signer, SecretAccessKey: strings.Repeat("s", 40)}, nil
			})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			if checkUserCreateBounds(ctx, sdk, original, base, account) != tc.pass || index != len(steps) {
				t.Fatal("wrong boundary result, request bound or independent cleanup")
			}
		})
	}
}
