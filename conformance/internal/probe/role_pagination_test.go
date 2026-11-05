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

func TestRolePaginationPageFieldRegressions(t *testing.T) {
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	want := []types.Role{
		{RoleName: aws.String("a"), Path: aws.String("/lab/"), RoleId: aws.String("id-a"), Arn: aws.String("arn:aws:iam::123456789012:role/lab/a"), CreateDate: &date, AssumeRolePolicyDocument: aws.String("encoded-trust-a"), MaxSessionDuration: aws.Int32(3600)},
		{RoleName: aws.String("z"), Path: aws.String("/lab/nested/"), RoleId: aws.String("id-z"), Arn: aws.String("arn:aws:iam::123456789012:role/lab/nested/z"), CreateDate: &date, AssumeRolePolicyDocument: aws.String("encoded-trust-z"), Description: aws.String(""), MaxSessionDuration: aws.Int32(7200)},
	}
	valid := func() *iam.ListRolesOutput {
		return &iam.ListRolesOutput{Roles: append([]types.Role(nil), want...), IsTruncated: true, Marker: aws.String("synthetic-marker")}
	}
	if !rolePaginationPageFields(valid(), want, true) || !rolePageFields(&iam.ListRolesOutput{}, nil) || rolePaginationPageFields(nil, want, true) {
		t.Fatal("IAM-PAGE-001: valid/missing role page handling failed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*iam.ListRolesOutput)
	}{
		{"order", func(v *iam.ListRolesOutput) { v.Roles[0], v.Roles[1] = v.Roles[1], v.Roles[0] }},
		{"duplicate", func(v *iam.ListRolesOutput) { v.Roles[1] = v.Roles[0] }},
		{"missing", func(v *iam.ListRolesOutput) { v.Roles = v.Roles[:1] }},
		{"extra", func(v *iam.ListRolesOutput) { v.Roles = append(v.Roles, v.Roles[0]) }},
		{"id", func(v *iam.ListRolesOutput) { v.Roles[1].RoleId = aws.String("foreign") }},
		{"path", func(v *iam.ListRolesOutput) { v.Roles[1].Path = aws.String("/other/") }},
		{"arn", func(v *iam.ListRolesOutput) { v.Roles[1].Arn = aws.String("foreign") }},
		{"date", func(v *iam.ListRolesOutput) { v.Roles[1].CreateDate = aws.Time(date.Add(time.Second)) }},
		{"trust", func(v *iam.ListRolesOutput) { v.Roles[1].AssumeRolePolicyDocument = aws.String("changed") }},
		{"description-omission", func(v *iam.ListRolesOutput) { v.Roles[1].Description = nil }},
		{"duration", func(v *iam.ListRolesOutput) { v.Roles[1].MaxSessionDuration = aws.Int32(3600) }},
		{"missing-marker", func(v *iam.ListRolesOutput) { v.Marker = nil }},
		{"empty-marker", func(v *iam.ListRolesOutput) { v.Marker = aws.String("") }},
		{"truncated", func(v *iam.ListRolesOutput) { v.IsTruncated = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := valid()
			tc.mutate(got)
			if rolePaginationPageFields(got, want, true) {
				t.Fatal("IAM-PAGE-001: corrupted ordered role page accepted")
			}
		})
	}
	last := valid()
	last.IsTruncated, last.Marker = false, nil
	if !rolePageFields(last, want) {
		t.Fatal("IAM-PAGE-001: valid final role page rejected")
	}
	last.Marker = aws.String("")
	if rolePageFields(last, want) {
		t.Fatal("IAM-PAGE-001: empty final marker accepted")
	}
}

// Independent Query fixtures exercise the pinned SDK's serialization/decoding
// and precise failure cleanup. This scripted transport is not a product emulator.
func TestRolePaginationSDKSequenceAndCleanup(t *testing.T) {
	const account, prefix, path = "123456789012", "synthetic", "/lab/"
	id := strings.Repeat("a", 32)
	trust := trustPolicy("arn:aws:iam::" + account + ":user/bootstrap")
	encoded := url.QueryEscape(trust)
	date := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	model := func(name, path, id string, duration int32, description *string) types.Role {
		return types.Role{RoleName: aws.String(name), Path: aws.String(path), RoleId: aws.String(id), Arn: aws.String("arn:aws:iam::" + account + ":role" + path + name), CreateDate: &date, AssumeRolePolicyDocument: aws.String(encoded), MaxSessionDuration: aws.Int32(duration), Description: description}
	}
	original := []types.Role{model(prefix+"-other", path, "id-other", 3600, aws.String("")), model(prefix+"-reader", path, "id-reader", 7200, aws.String("read"))}
	roleXML := func(name, path, id string, duration int32, description *string) string {
		body := "<Path>" + path + "</Path><RoleName>" + name + "</RoleName><RoleId>" + id + "</RoleId><Arn>arn:aws:iam::" + account + ":role" + path + name + "</Arn><CreateDate>2026-10-04T00:00:00Z</CreateDate><AssumeRolePolicyDocument>" + encoded + "</AssumeRolePolicyDocument><MaxSessionDuration>" + strconv.Itoa(int(duration)) + "</MaxSessionDuration>"
		if description != nil {
			body += "<Description>" + *description + "</Description>"
		}
		return body
	}
	other := roleXML(prefix+"-other", path, "id-other", 3600, aws.String(""))
	reader := roleXML(prefix+"-reader", path, "id-reader", 7200, aws.String("read"))
	z := roleXML(prefix+"-z", path+"nested/", "id-z", 3600, nil)
	replacement := roleXML(prefix+"-s", path+"nested/", "id-s", 7200, aws.String("pagination replacement"))
	response := func(action, result string) string {
		if result != "" {
			result = "<" + action + "Result>" + result + "</" + action + "Result>"
		}
		return "<" + action + `Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/">` + result + "<ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	page := func(roles []string, more bool, marker string) string {
		body := "<Roles>"
		for _, role := range roles {
			body += "<member>" + role + "</member>"
		}
		body += "</Roles><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
		if marker != "" {
			body += "<Marker>" + marker + "</Marker>"
		}
		return response("ListRoles", body)
	}
	type step struct {
		action string
		params map[string]string
		status int
		body   string
	}
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	basePlan := []step{
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1000"}, 200, page([]string{other, reader}, false, "")},
		{"GetRole", map[string]string{"RoleName": prefix + "-z"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{"CreateRole", map[string]string{"RoleName": prefix + "-z", "Path": path + "nested/", "AssumeRolePolicyDocument": trust}, 200, response("CreateRole", "<Role>"+z+"</Role>")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1"}, 200, page([]string{other}, true, "first")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "first"}, 200, page([]string{reader}, true, "second")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "second"}, 200, page([]string{z}, false, "")},
		{"ListRoles", map[string]string{"PathPrefix": path}, 200, page([]string{other, reader, z}, false, "")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1000"}, 200, page([]string{other, reader, z}, false, "")},
		{"ListRoles", map[string]string{"PathPrefix": path + "empty/"}, 200, page(nil, false, "")},
		{"ListRoles", map[string]string{"PathPrefix": path + "nested/", "Marker": "first"}, 400, validation},
		{"ListRoles", map[string]string{"PathPrefix": path, "Marker": "first!"}, 400, validation},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1001"}, 400, validation},
		{"ListUsers", map[string]string{"PathPrefix": path, "Marker": "first"}, 400, validation},
		{"DeleteRole", map[string]string{"RoleName": prefix + "-z"}, 200, response("DeleteRole", "")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1000"}, 200, page([]string{other, reader}, false, "")},
	}
	plan := append([]step(nil), basePlan[:13]...)
	plan = append(plan, []step{
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1"}, 200, page([]string{other}, true, "mutation-first")},
		{"DeleteRole", map[string]string{"RoleName": prefix + "-z"}, 200, response("DeleteRole", "")},
		{"GetRole", map[string]string{"RoleName": prefix + "-z"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{"GetRole", map[string]string{"RoleName": prefix + "-s"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{"CreateRole", map[string]string{"RoleName": prefix + "-s", "Path": path + "nested/", "AssumeRolePolicyDocument": trust, "Description": "pagination replacement", "MaxSessionDuration": "7200"}, 200, response("CreateRole", "<Role>"+replacement+"</Role>")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "mutation-first"}, 200, page([]string{reader}, true, "mutation-next")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1", "Marker": "mutation-next"}, 200, page([]string{replacement}, false, "")},
		{"ListRoles", map[string]string{"PathPrefix": path, "MaxItems": "1000"}, 200, page([]string{other, reader, replacement}, false, "")},
		{"DeleteRole", map[string]string{"RoleName": prefix + "-s"}, 200, response("DeleteRole", "")},
		{"DeleteRole", map[string]string{"RoleName": prefix + "-z"}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		basePlan[14],
	}...)
	for _, scenario := range []string{
		"valid", "initial-inventory", "preexisting-name", "malformed-create", "lost-create-response", "reused-role-id",
		"wrong-first-role", "wrong-second-role", "repeated-marker", "missing-marker", "wrong-final-role", "final-marker",
		"default-page-missing", "maximum-page-reordered", "empty-page-nonempty", "wrong-filter-error", "altered-marker-error", "upper-size-error", "wrong-action-error",
		"cleanup-failure", "already-removed-cleanup", "restoration-failure", "caller-canceled",
		"mutation-first-invalid", "delete-failed", "deleted-role-readable", "replacement-preexisting",
		"replacement-malformed", "replacement-lost-response", "replacement-reused-deleted-id", "replacement-reused-survivor-id",
		"survivor-fields-corrupt", "mutation-repeated-marker", "mutation-missing-marker", "deleted-role-returned",
		"replacement-skipped", "replacement-fields-corrupt", "mutation-final-marker", "current-state-stale", "mutation-caller-canceled",
	} {
		t.Run(scenario, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			stop := -1
			switch scenario {
			case "initial-inventory":
				steps[0].body = page([]string{reader, other}, false, "")
				stop = 0
			case "preexisting-name":
				steps[1].status, steps[1].body = 200, response("GetRole", "<Role>"+z+"</Role>")
				stop = 1
			case "malformed-create":
				steps[2].body = response("CreateRole", "<Role></Role>")
				stop = 2
			case "lost-create-response":
				stop = 2
			case "reused-role-id":
				steps[2].body = response("CreateRole", "<Role>"+roleXML(prefix+"-z", path+"nested/", "id-reader", 3600, nil)+"</Role>")
				stop = 2
			case "wrong-first-role":
				steps[3].body = page([]string{reader}, true, "first")
				stop = 3
			case "wrong-second-role":
				steps[4].body = page([]string{other}, true, "second")
				stop = 4
			case "repeated-marker":
				steps[4].body = page([]string{reader}, true, "first")
				stop = 4
			case "missing-marker":
				steps[3].body = page([]string{other}, true, "")
				stop = 3
			case "wrong-final-role":
				steps[5].body = page([]string{reader}, false, "")
				stop = 5
			case "final-marker":
				steps[5].body = page([]string{z}, false, "unexpected")
				stop = 5
			case "default-page-missing":
				steps[6].body = page([]string{other, reader}, false, "")
				stop = 6
			case "maximum-page-reordered":
				steps[7].body = page([]string{reader, other, z}, false, "")
				stop = 7
			case "empty-page-nonempty":
				steps[8].body = page([]string{z}, false, "")
				stop = 8
			case "wrong-filter-error":
				stop = 9
			case "altered-marker-error":
				stop = 10
			case "upper-size-error":
				stop = 11
			case "wrong-action-error":
				stop = 12
			case "cleanup-failure":
				steps[21].status, steps[21].body = 409, syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", id)
			case "already-removed-cleanup":
				steps[21].status, steps[21].body = 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)
			case "restoration-failure":
				steps[23].body = page([]string{other, reader, replacement}, false, "")
			case "caller-canceled":
				stop = 3
			case "mutation-first-invalid":
				steps[13].body = page([]string{other}, false, "")
				stop = 13
			case "delete-failed":
				steps[14].status, steps[14].body = 409, syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", id)
				stop = 14
			case "deleted-role-readable":
				steps[15].status, steps[15].body = 200, response("GetRole", "<Role>"+z+"</Role>")
				stop = 15
			case "replacement-preexisting":
				steps[16].status, steps[16].body = 200, response("GetRole", "<Role>"+replacement+"</Role>")
				stop = 16
			case "replacement-malformed":
				steps[17].body = response("CreateRole", "<Role></Role>")
				stop = 17
			case "replacement-lost-response":
				stop = 17
			case "replacement-reused-deleted-id", "replacement-reused-survivor-id":
				reused := "id-z"
				if scenario == "replacement-reused-survivor-id" {
					reused = "id-reader"
				}
				steps[17].body = response("CreateRole", "<Role>"+roleXML(prefix+"-s", path+"nested/", reused, 7200, aws.String("pagination replacement"))+"</Role>")
				stop = 17
			case "survivor-fields-corrupt":
				steps[18].body = page([]string{roleXML(prefix+"-reader", path, "id-reader", 3600, aws.String("read"))}, true, "mutation-next")
				stop = 18
			case "mutation-repeated-marker":
				steps[18].body = page([]string{reader}, true, "mutation-first")
				stop = 18
			case "mutation-missing-marker":
				steps[18].body = page([]string{reader}, true, "")
				stop = 18
			case "deleted-role-returned":
				steps[19].body = page([]string{z}, false, "")
				stop = 19
			case "replacement-skipped":
				steps[19].body = page(nil, false, "")
				stop = 19
			case "replacement-fields-corrupt":
				steps[19].body = page([]string{roleXML(prefix+"-s", path+"nested/", "id-s", 3600, aws.String("pagination replacement"))}, false, "")
				stop = 19
			case "mutation-final-marker":
				steps[19].body = page([]string{replacement}, false, "unexpected")
				stop = 19
			case "current-state-stale":
				steps[20].body = page([]string{other, reader, z}, false, "")
				stop = 20
			case "mutation-caller-canceled":
				stop = 18
			}
			if stop >= 9 && stop <= 12 {
				steps[stop].status = 403
			}
			if stop >= 0 {
				steps = steps[:stop+1]
				if stop >= 17 {
					steps = append(steps, plan[21], plan[22])
				} else if stop >= 15 {
					steps = append(steps, plan[22])
				} else if stop >= 2 {
					steps = append(steps, basePlan[13])
				}
				steps = append(steps, basePlan[14])
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("IAM-PAGE-001: unbounded or unexpected role request")
				}
				at := index
				expected := steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("IAM-PAGE-001: cleanup used canceled caller context")
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal("IAM-PAGE-001: unreadable synthetic request")
				}
				values, err := url.ParseQuery(string(data))
				if err != nil || values.Get("Action") != expected.action || values.Get("Version") != "2010-05-08" || len(values) != len(expected.params)+2 {
					t.Fatal("IAM-PAGE-001: incorrect role request inventory")
				}
				for key, value := range expected.params {
					if len(values[key]) != 1 || values.Get(key) != value {
						t.Fatal("IAM-PAGE-001: role filter/name/size/cursor not forwarded exactly")
					}
				}
				if scenario == "lost-create-response" && at == 2 {
					return nil, context.DeadlineExceeded
				}
				if scenario == "replacement-lost-response" && at == 17 {
					return nil, context.DeadlineExceeded
				}
				if (scenario == "caller-canceled" && at == 3) || (scenario == "mutation-caller-canceled" && at == 18) {
					cancel()
					return nil, context.Canceled
				}
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {id}}, Body: io.NopCloser(strings.NewReader(expected.body)), Request: r}, nil
			})}
			sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret"}, nil
			})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			if checkRolePagination(ctx, sdk, original, prefix, path, account, trust) != (scenario == "valid" || scenario == "already-removed-cleanup") || index != len(steps) {
				t.Fatal("IAM-PAGE-001: incorrect role acceptance, bounded sequence or public cleanup")
			}
		})
	}
}
