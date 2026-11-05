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

func TestUserPageFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := []types.User{
		{UserName: aws.String("a"), Path: aws.String("/lab/"), UserId: aws.String("id-a"), Arn: aws.String("arn:aws:iam::123456789012:user/lab/a"), CreateDate: &date},
		{UserName: aws.String("z"), Path: aws.String("/lab/"), UserId: aws.String("id-z"), Arn: aws.String("arn:aws:iam::123456789012:user/lab/z"), CreateDate: &date},
	}
	valid := func() *iam.ListUsersOutput {
		return &iam.ListUsersOutput{Users: append([]types.User(nil), want...), IsTruncated: true, Marker: aws.String("synthetic-marker")}
	}
	if !userPageFields(valid(), want, true) || !userPageFields(&iam.ListUsersOutput{}, nil, false) || userPageFields(nil, want, true) {
		t.Fatal("IAM-PAGE-001: valid/missing user page handling failed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*iam.ListUsersOutput)
	}{
		{"order", func(v *iam.ListUsersOutput) { v.Users[0], v.Users[1] = v.Users[1], v.Users[0] }},
		{"duplicate", func(v *iam.ListUsersOutput) { v.Users[1] = v.Users[0] }},
		{"missing", func(v *iam.ListUsersOutput) { v.Users = v.Users[:1] }},
		{"extra", func(v *iam.ListUsersOutput) { v.Users = append(v.Users, v.Users[0]) }},
		{"wrong-path", func(v *iam.ListUsersOutput) { v.Users[1].Path = aws.String("/other/") }},
		{"wrong-arn", func(v *iam.ListUsersOutput) { v.Users[1].Arn = aws.String("foreign") }},
		{"wrong-date", func(v *iam.ListUsersOutput) { v.Users[1].CreateDate = aws.Time(date.Add(time.Second)) }},
		{"missing-marker", func(v *iam.ListUsersOutput) { v.Marker = nil }},
		{"empty-marker", func(v *iam.ListUsersOutput) { v.Marker = aws.String("") }},
		{"wrong-truncated", func(v *iam.ListUsersOutput) { v.IsTruncated = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := valid()
			tc.mutate(got)
			if userPageFields(got, want, true) {
				t.Fatal("IAM-PAGE-001: corrupted ordered user page accepted")
			}
		})
	}
	last := valid()
	last.IsTruncated, last.Marker = false, nil
	if !userPageFields(last, want, false) {
		t.Fatal("IAM-PAGE-001: valid final page rejected")
	}
	last.Marker = aws.String("")
	if userPageFields(last, want, false) {
		t.Fatal("IAM-PAGE-001: empty final marker accepted")
	}
}

// Scripted independent Query responses exercise actual pinned SDK decoding and
// request serialization. This is a harness regression, not a Core emulator.
func TestUserPaginationSDKSequenceAndCleanup(t *testing.T) {
	const account, name, path = "123456789012", "synthetic", "/lab/"
	id := strings.Repeat("a", 32)
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	original := &types.User{UserName: aws.String(name), Path: aws.String(path), UserId: aws.String("id-base"), Arn: aws.String("arn:aws:iam::" + account + ":user/lab/synthetic"), CreateDate: &date}
	user := func(name, path, id string) string {
		return "<Path>" + path + "</Path><UserName>" + name + "</UserName><UserId>" + id + "</UserId><Arn>arn:aws:iam::" + account + ":user" + path + name + "</Arn><CreateDate>2026-10-04T00:00:00Z</CreateDate>"
	}
	base := user(name, path, "id-base")
	a := user(name+"-a", path, "id-a")
	z := user(name+"-z", path+"nested/", "id-z")
	m := user(name+"-m", path, "id-m")
	response := func(action, result string) string {
		if result != "" {
			result = "<" + action + "Result>" + result + "</" + action + "Result>"
		}
		return "<" + action + `Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/">` + result + "<ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	page := func(users []string, more bool, marker string) string {
		body := "<Users>"
		for _, u := range users {
			body += "<member>" + u + "</member>"
		}
		body += "</Users><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
		if marker != "" {
			body += "<Marker>" + marker + "</Marker>"
		}
		return response("ListUsers", body)
	}
	type step struct {
		action string
		params map[string]string
		status int
		body   string
	}
	basePlan := []step{
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1"}, 200, page([]string{base}, false, "")},
		{"GetUser", map[string]string{"UserName": name + "-z"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{"CreateUser", map[string]string{"UserName": name + "-z", "Path": path + "nested/"}, 200, response("CreateUser", "<User>"+z+"</User>")},
		{"GetUser", map[string]string{"UserName": name + "-a"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{"CreateUser", map[string]string{"UserName": name + "-a", "Path": path}, 200, response("CreateUser", "<User>"+a+"</User>")},
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1"}, 200, page([]string{base}, true, "first")},
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "first"}, 200, page([]string{a}, true, "second")},
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "second"}, 200, page([]string{z}, false, "")},
		{"ListUsers", map[string]string{"PathPrefix": path}, 200, page([]string{base, a, z}, false, "")},
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1000"}, 200, page([]string{base, a, z}, false, "")},
		{"ListUsers", map[string]string{"PathPrefix": path + "empty/"}, 200, page(nil, false, "")},
		{"ListUsers", map[string]string{"PathPrefix": path + "nested/", "Marker": "first"}, 400, syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{"ListUsers", map[string]string{"PathPrefix": path, "Marker": "first!"}, 400, syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1001"}, 400, syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{"ListRoles", map[string]string{"PathPrefix": path, "Marker": "first"}, 400, syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)},
		{"DeleteUser", map[string]string{"UserName": name + "-a"}, 200, response("DeleteUser", "")},
		{"DeleteUser", map[string]string{"UserName": name + "-z"}, 200, response("DeleteUser", "")},
		{"ListUsers", map[string]string{"PathPrefix": path}, 200, page([]string{base}, false, "")},
	}
	plan := append([]step(nil), basePlan[:15]...)
	plan = append(plan, []step{
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1"}, 200, page([]string{base}, true, "mutation-first")},
		{"DeleteUser", map[string]string{"UserName": name + "-a"}, 200, response("DeleteUser", "")},
		{"GetUser", map[string]string{"UserName": name + "-a"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{"GetUser", map[string]string{"UserName": name + "-m"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{"CreateUser", map[string]string{"UserName": name + "-m", "Path": path}, 200, response("CreateUser", "<User>"+m+"</User>")},
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "mutation-first"}, 200, page([]string{m}, true, "mutation-next")},
		{"ListUsers", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "mutation-next"}, 200, page([]string{z}, false, "")},
		{"ListUsers", map[string]string{"PathPrefix": path}, 200, page([]string{base, m, z}, false, "")},
		{"DeleteUser", map[string]string{"UserName": name + "-m"}, 200, response("DeleteUser", "")},
		{"DeleteUser", map[string]string{"UserName": name + "-a"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		basePlan[16], basePlan[17],
	}...)
	for _, scenario := range []string{
		"valid", "wrong-second-user", "repeated-marker", "missing-marker", "malformed-create", "preexisting-name",
		"already-removed-cleanup", "cleanup-failure", "restoration-failure", "mutation-first-invalid",
		"delete-failed", "deleted-user-readable", "replacement-preexisting", "replacement-malformed", "replacement-reused-id",
		"deleted-user-returned", "replacement-skipped", "replacement-fields-corrupt", "mutation-repeated-marker",
		"mutation-missing-marker", "mutation-last-invalid", "current-state-stale",
	} {
		t.Run(scenario, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			switch scenario {
			case "wrong-second-user", "repeated-marker":
				if scenario == "wrong-second-user" {
					steps[6].body = page([]string{base}, true, "second")
				} else {
					steps[6].body = page([]string{a}, true, "first")
				}
				steps = append(steps[:7], basePlan[15:]...)
			case "missing-marker":
				steps[5].body = page([]string{base}, true, "")
				steps = append(steps[:6], basePlan[15:]...)
			case "malformed-create":
				steps[4].body = response("CreateUser", "<User></User>")
				steps = append(steps[:5], basePlan[15:]...)
			case "preexisting-name":
				steps[1].status, steps[1].body = 200, response("GetUser", "<User>"+z+"</User>")
				steps = append(steps[:2], basePlan[17])
			case "cleanup-failure":
				steps[23].status, steps[23].body = 409, syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", id)
			case "already-removed-cleanup":
				steps[23].status, steps[23].body = 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)
			case "restoration-failure":
				steps[26].body = page([]string{base, m}, false, "")
			case "mutation-first-invalid":
				steps[15].body = page([]string{base}, false, "")
				steps = append(steps[:16], basePlan[15:]...)
			case "delete-failed":
				steps[16].status, steps[16].body = 409, syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", id)
				steps = append(steps[:17], basePlan[15:]...)
			case "deleted-user-readable":
				steps[17].status, steps[17].body = 200, response("GetUser", "<User>"+a+"</User>")
				steps = append(steps[:18], basePlan[15:]...)
			case "replacement-preexisting":
				steps[18].status, steps[18].body = 200, response("GetUser", "<User>"+m+"</User>")
				steps = append(steps[:19], plan[24:]...)
			case "replacement-malformed", "replacement-reused-id":
				if scenario == "replacement-malformed" {
					steps[19].body = response("CreateUser", "<User></User>")
				} else {
					steps[19].body = response("CreateUser", "<User>"+user(name+"-m", path, "id-a")+"</User>")
				}
				steps = append(steps[:20], plan[23:]...)
			case "deleted-user-returned", "replacement-skipped", "replacement-fields-corrupt", "mutation-repeated-marker", "mutation-missing-marker":
				switch scenario {
				case "deleted-user-returned":
					steps[20].body = page([]string{a}, true, "mutation-next")
				case "replacement-skipped":
					steps[20].body = page([]string{z}, false, "")
				case "replacement-fields-corrupt":
					steps[20].body = page([]string{user(name+"-m", path+"nested/", "id-m")}, true, "mutation-next")
				case "mutation-repeated-marker":
					steps[20].body = page([]string{m}, true, "mutation-first")
				case "mutation-missing-marker":
					steps[20].body = page([]string{m}, true, "")
				}
				steps = append(steps[:21], plan[23:]...)
			case "mutation-last-invalid":
				steps[21].body = page([]string{z}, true, "unexpected")
				steps = append(steps[:22], plan[23:]...)
			case "current-state-stale":
				steps[22].body = page([]string{base, a, z}, false, "")
			}
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("IAM-PAGE-001: unbounded or unexpected SDK request")
				}
				expected := steps[index]
				index++
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal("IAM-PAGE-001: unreadable synthetic request")
				}
				values, err := url.ParseQuery(string(data))
				if err != nil || values.Get("Action") != expected.action || values.Get("Version") != "2010-05-08" || len(values) != len(expected.params)+2 {
					t.Fatal("IAM-PAGE-001: incorrect operation/request inventory")
				}
				for key, value := range expected.params {
					if len(values[key]) != 1 || values.Get(key) != value {
						t.Fatal("IAM-PAGE-001: filter/name/size/cursor not forwarded exactly")
					}
				}
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {id}}, Body: io.NopCloser(strings.NewReader(expected.body)), Request: r}, nil
			})}
			sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret"}, nil
			})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			if checkUserPagination(context.Background(), sdk, original, name, path, account) != (scenario == "valid" || scenario == "already-removed-cleanup") || index != len(steps) {
				t.Fatal("IAM-PAGE-001: incorrect acceptance, bounded sequence or public cleanup")
			}
		})
	}
}
