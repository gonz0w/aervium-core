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

func TestUserPolicyPaginationPageRegressions(t *testing.T) {
	valid := &iam.ListUserPoliciesOutput{PolicyNames: []string{"deny", "read"}, IsTruncated: true, Marker: aws.String("opaque")}
	if !userPolicyListFields(valid, []string{"deny", "read"}, true) || !userPolicyListFields(&iam.ListUserPoliciesOutput{}, nil, false) || userPolicyListFields(nil, nil, false) {
		t.Fatal("IAM-PAGE-001: valid/missing user policy page handling failed")
	}
	for _, names := range [][]string{{"read", "deny"}, {"deny", "deny"}, {"deny"}, {"deny", "read", "extra"}} {
		got := *valid
		got.PolicyNames = names
		if userPolicyListFields(&got, []string{"deny", "read"}, true) {
			t.Fatal("IAM-PAGE-001: incorrect policy membership/order accepted")
		}
	}
	for _, marker := range []*string{nil, aws.String("")} {
		got := *valid
		got.Marker = marker
		if userPolicyListFields(&got, []string{"deny", "read"}, true) {
			t.Fatal("IAM-PAGE-001: missing next policy marker accepted")
		}
	}
	for _, marker := range []*string{aws.String(""), aws.String("extra")} {
		got := *valid
		got.IsTruncated = false
		got.Marker = marker
		if userPolicyListFields(&got, []string{"deny", "read"}, false) {
			t.Fatal("IAM-PAGE-001: final policy marker accepted")
		}
	}
	got := *valid
	got.IsTruncated = false
	if userPolicyListFields(&got, []string{"deny", "read"}, true) {
		t.Fatal("IAM-PAGE-001: incorrect truncation accepted")
	}
}

func TestUserPolicyPaginationSDKSequenceAndCleanup(t *testing.T) {
	const user = "policy-fixture"
	const id = "0123456789abcdef0123456789abcdef"
	deny := `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:GetUser","Resource":"*"}}`
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}}`
	original := []knownPolicy{{"deny", deny}, {"read", read}}
	response := func(action, body string) string {
		if body != "" {
			body = "<" + action + "Result>" + body + "</" + action + "Result>"
		}
		return "<" + action + `Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/">` + body + "<ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	policy := func(name, document string) string {
		return response("GetUserPolicy", "<UserName>"+user+"</UserName><PolicyName>"+name+"</PolicyName><PolicyDocument>"+url.QueryEscape(document)+"</PolicyDocument>")
	}
	page := func(names []string, more bool, marker string) string {
		body := "<PolicyNames>"
		for _, name := range names {
			body += "<member>" + name + "</member>"
		}
		body += "</PolicyNames><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
		if marker != "" {
			body += "<Marker>" + marker + "</Marker>"
		}
		return response("ListUserPolicies", body)
	}
	type step struct {
		action string
		params map[string]string
		status int
		body   string
	}
	list := func(size, marker string, names []string, more bool, next string) step {
		params := map[string]string{"UserName": user}
		if size != "" {
			params["MaxItems"] = size
		}
		if marker != "" {
			params["Marker"] = marker
		}
		return step{"ListUserPolicies", params, 200, page(names, more, next)}
	}
	get := func(name, document string) step {
		return step{"GetUserPolicy", map[string]string{"UserName": user, "PolicyName": name}, 200, policy(name, document)}
	}
	missing := syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	tempMissing := step{"GetUserPolicy", map[string]string{"UserName": user, "PolicyName": "z-pagination"}, 404, missing}
	deleteTemp := step{"DeleteUserPolicy", map[string]string{"UserName": user, "PolicyName": "z-pagination"}, 200, response("DeleteUserPolicy", "")}
	plan := []step{
		list("1000", "", []string{"deny", "read"}, false, ""), get("deny", deny), get("read", read), tempMissing,
		{"PutUserPolicy", map[string]string{"UserName": user, "PolicyName": "z-pagination", "PolicyDocument": read}, 200, response("PutUserPolicy", "")},
		get("z-pagination", read),
		list("1", "", []string{"deny"}, true, "first"), list("1", "first", []string{"read"}, true, "second"), list("1", "second", []string{"z-pagination"}, false, ""),
		list("", "", []string{"deny", "read", "z-pagination"}, false, ""), list("1000", "", []string{"deny", "read", "z-pagination"}, false, ""),
		{"ListUserPolicies", map[string]string{"UserName": "bootstrap", "Marker": "first"}, 400, validation},
		{"ListUserPolicies", map[string]string{"UserName": user, "Marker": "first!"}, 400, validation},
		{"ListAccessKeys", map[string]string{"UserName": user, "Marker": "first"}, 400, validation},
		{"ListUserPolicies", map[string]string{"UserName": user, "MaxItems": "0"}, 400, validation},
		{"ListUserPolicies", map[string]string{"UserName": user, "MaxItems": "1001"}, 400, validation},
		deleteTemp, tempMissing, list("", "second", nil, false, ""),
		{"DeleteUserPolicy", map[string]string{"UserName": user, "PolicyName": "z-pagination"}, 404, missing},
		list("1000", "", []string{"deny", "read"}, false, ""), get("deny", deny), get("read", read),
	}
	for _, scenario := range []string{
		"valid", "initial-inventory", "initial-document", "preexisting-name", "lost-put", "failed-put", "temporary-document",
		"wrong-first", "wrong-next", "repeated-marker", "missing-marker", "wrong-final", "final-marker", "default-missing", "maximum-reordered",
		"changed-user-error", "altered-marker-error", "wrong-action-error", "zero-size-error", "upper-size-error", "delete-failed", "deleted-readable",
		"empty-nonempty", "empty-marker", "cleanup-failed", "already-removed", "restoration-names", "restoration-document", "caller-canceled",
	} {
		t.Run(scenario, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			stop := -1
			switch scenario {
			case "initial-inventory":
				steps[0].body = page([]string{"read", "deny"}, false, "")
				stop = 0
			case "initial-document":
				steps[1].body = policy("deny", read)
				stop = 1
			case "preexisting-name":
				steps[3] = get("z-pagination", read)
				stop = 3
			case "lost-put":
				stop = 4
			case "failed-put":
				steps[4].status = 400
				steps[4].body = syntheticError(queryNamespace("iam"), "Sender", "MalformedPolicyDocument", id)
				stop = 4
			case "temporary-document":
				steps[5].body = policy("z-pagination", deny)
				stop = 5
			case "wrong-first":
				steps[6].body = page([]string{"read"}, true, "first")
				stop = 6
			case "wrong-next":
				steps[7].body = page([]string{"deny"}, true, "second")
				stop = 7
			case "repeated-marker":
				steps[7].body = page([]string{"read"}, true, "first")
				stop = 7
			case "missing-marker":
				steps[6].body = page([]string{"deny"}, true, "")
				stop = 6
			case "wrong-final":
				steps[8].body = page([]string{"read"}, false, "")
				stop = 8
			case "final-marker":
				steps[8].body = page([]string{"z-pagination"}, false, "extra")
				stop = 8
			case "default-missing":
				steps[9].body = page([]string{"deny", "read"}, false, "")
				stop = 9
			case "maximum-reordered":
				steps[10].body = page([]string{"read", "deny", "z-pagination"}, false, "")
				stop = 10
			case "changed-user-error":
				stop = 11
			case "altered-marker-error":
				stop = 12
			case "wrong-action-error":
				stop = 13
			case "zero-size-error":
				stop = 14
			case "upper-size-error":
				stop = 15
			case "delete-failed":
				steps[16].status = 403
				steps[16].body = syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)
				stop = 16
			case "deleted-readable":
				steps[17] = get("z-pagination", read)
				stop = 17
			case "empty-nonempty":
				steps[18].body = page([]string{"z-pagination"}, false, "")
				stop = 18
			case "empty-marker":
				steps[18].body = page(nil, false, "extra")
				stop = 18
			case "cleanup-failed":
				steps[19].status = 403
				steps[19].body = syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)
			case "already-removed":
				steps[19] = deleteTemp
			case "restoration-names":
				steps[20].body = page([]string{"deny", "read", "z-pagination"}, false, "")
			case "restoration-document":
				steps[21].body = policy("deny", read)
			case "caller-canceled":
				stop = 5
			}
			if stop >= 11 && stop <= 15 {
				steps[stop].status = 403
			}
			if stop >= 0 {
				steps = steps[:stop+1]
				if stop >= 4 {
					cleanup := deleteTemp
					if stop >= 17 {
						cleanup = plan[19]
					}
					steps = append(steps, cleanup)
				}
				steps = append(steps, plan[20:]...)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("IAM-PAGE-001: unexpected or unbounded user policy request")
				}
				at := index
				expected := steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("IAM-PAGE-001: finalization used canceled caller context")
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal("IAM-PAGE-001: unreadable synthetic request")
				}
				values, err := url.ParseQuery(string(data))
				if err != nil || values.Get("Action") != expected.action || values.Get("Version") != "2010-05-08" || len(values) != len(expected.params)+2 {
					t.Fatal("IAM-PAGE-001: incorrect user policy request inventory")
				}
				for key, value := range expected.params {
					if len(values[key]) != 1 || values.Get(key) != value {
						t.Fatal("IAM-PAGE-001: policy name/text/size/cursor not forwarded exactly")
					}
				}
				if scenario == "lost-put" && at == 4 {
					return nil, context.DeadlineExceeded
				}
				if scenario == "caller-canceled" && at == 5 {
					cancel()
					return nil, context.Canceled
				}
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {id}}, Body: io.NopCloser(strings.NewReader(expected.body)), Request: r}, nil
			})}
			sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret"}, nil
			})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			if checkUserPolicyPagination(ctx, sdk, user, original) != (scenario == "valid" || scenario == "already-removed") || index != len(steps) {
				t.Fatal("IAM-PAGE-001: incorrect user policy acceptance, bounded requests or public finalization")
			}
		})
	}
}

func TestUserPolicyMutationWalkSDKSequenceAndCleanup(t *testing.T) {
	const account, name, id = "123456789012", "probe-user", "0123456789abcdef0123456789abcdef"
	const rootKey, firstKey = "RRRRRRRRRRRRRRRRRRRR", "AAAAAAAAAAAAAAAAAAAA"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	rootDate := date.Add(-time.Minute)
	knownUser := func(name, userID string) types.User {
		return types.User{UserName: aws.String(name), UserId: aws.String(userID), Arn: aws.String("arn:aws:iam::" + account + ":user/" + name), Path: aws.String("/"), CreateDate: &date}
	}
	users := []types.User{knownUser("bootstrap", "id-bootstrap"), knownUser(name, "id-user")}
	userXML := func(v types.User) string {
		return "<UserName>" + *v.UserName + "</UserName><UserId>" + *v.UserId + "</UserId><Arn>" + *v.Arn + "</Arn><Path>/</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
	}

	key := &types.AccessKey{UserName: aws.String(name), AccessKeyId: aws.String(firstKey), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date}
	deny := `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":["iam:GetUser","sts:GetCallerIdentity"],"Resource":"*"}}`
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iAm:gEtUsEr","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"` + *users[1].Arn + `"}}`
	original := []knownPolicy{{"deny", deny}, {"read", read}}
	bootstrapText := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`
	const middle, tail = "m-pagination", "z-pagination"
	const document = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	metadata := func(user, key string, created time.Time) string {
		return "<member><UserName>" + user + "</UserName><AccessKeyId>" + key + "</AccessKeyId><Status>Active</Status><CreateDate>" + created.Format(time.RFC3339) + "</CreateDate></member>"
	}
	get := func(user, policy, text string) step {
		return step{rootKey, "GetUserPolicy", url.Values{"UserName": {user}, "PolicyName": {policy}}, 200, response("iam", "GetUserPolicy", "<UserName>"+user+"</UserName><PolicyName>"+policy+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	listed := func(user string, policies []string, more bool, marker, size string) step {
		body := "<PolicyNames>"
		for _, p := range policies {
			body += "<member>" + p + "</member>"
		}
		body += "</PolicyNames><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
		if marker != "" {
			body += "<Marker>" + marker + "</Marker>"
		}
		params := url.Values{"UserName": {user}}
		if size != "" {
			params.Set("MaxItems", size)
		}
		return step{rootKey, "ListUserPolicies", params, 200, response("iam", "ListUserPolicies", body)}
	}
	userList := step{rootKey, "ListUsers", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListUsers", "<Users><member>"+userXML(users[0])+"</member><member>"+userXML(users[1])+"</member></Users><IsTruncated>false</IsTruncated>")}
	ownKeys := step{rootKey, "ListAccessKeys", url.Values{"UserName": {name}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata>"+metadata(name, firstKey, date)+"</AccessKeyMetadata><IsTruncated>false</IsTruncated>")}
	rootKeys := step{rootKey, "ListAccessKeys", url.Values{"UserName": {"bootstrap"}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata>"+metadata("bootstrap", rootKey, rootDate)+"</AccessKeyMetadata><IsTruncated>false</IsTruncated>")}
	rootPolicy := get("bootstrap", "bootstrap-admin", bootstrapText)
	state := func(m, z bool) []step {
		names := []string{"deny"}
		if m {
			names = append(names, middle)
		}
		names = append(names, "read")
		if z {
			names = append(names, tail)
		}
		steps := []step{userList, ownKeys, rootKeys, listed(name, names, false, "", "")}
		for _, p := range names {
			doc := document
			if p == "deny" {
				doc = deny
			}
			if p == "read" {
				doc = read
			}
			steps = append(steps, get(name, p, doc))
		}
		return append(steps, listed("bootstrap", []string{"bootstrap-admin"}, false, "", ""), rootPolicy, step{firstKey, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>id-user</UserId><Arn>"+*users[1].Arn+"</Arn>")})
	}
	absent := func(action, policy string) step {
		return step{rootKey, action, url.Values{"UserName": {name}, "PolicyName": {policy}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(policy string) step {
		return step{rootKey, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}, "PolicyDocument": {document}}, 200, response("iam", "PutUserPolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}}, 200, response("iam", "DeleteUserPolicy", "")}
	}
	page := func(cursor string, names []string, more bool, next string) step {
		v := listed(name, names, more, next, "1")
		if cursor != "" {
			v.params.Set("Marker", cursor)
		}
		return v
	}
	plan := append([]step{rootPolicy, rootKeys}, state(false, false)...)
	plan = append(plan, absent("GetUserPolicy", middle), absent("GetUserPolicy", tail))
	putIndices := []int{len(plan)}
	plan = append(plan, put(middle))
	plan = append(plan, state(true, false)...)
	putIndices = append(putIndices, len(plan))
	plan = append(plan, put(tail))
	plan = append(plan, state(true, true)...)
	pageIndices := []int{len(plan)}
	plan = append(plan, page("", []string{"deny"}, true, "after-deny"))
	plan = append(plan, state(true, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-deny", []string{middle}, true, "after-middle"))
	plan = append(plan, state(true, true)...)
	plan = append(plan, remove(tail), absent("GetUserPolicy", tail))
	plan = append(plan, state(true, false)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-middle", []string{"read"}, false, ""))
	plan = append(plan, state(true, false)...)
	putIndices = append(putIndices, len(plan))
	plan = append(plan, put(tail))
	plan = append(plan, state(true, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-middle", []string{"read"}, true, "after-read"))
	plan = append(plan, state(true, true)...)
	plan = append(plan, remove(middle), absent("GetUserPolicy", middle))
	plan = append(plan, state(false, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-middle", []string{"read"}, true, "after-read"))
	plan = append(plan, state(false, true)...)
	putIndices = append(putIndices, len(plan))
	plan = append(plan, put(middle))
	plan = append(plan, state(true, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-read", []string{tail}, false, ""))
	plan = append(plan, state(true, true)...)
	plan = append(plan, remove(tail), absent("GetUserPolicy", tail))
	plan = append(plan, state(true, false)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-read", nil, false, ""))
	plan = append(plan, state(true, false)...)
	normalEnd := len(plan)
	cleanup := []step{remove(middle), absent("GetUserPolicy", middle), absent("DeleteUserPolicy", tail), absent("GetUserPolicy", tail)}
	cleanup = append(cleanup, state(false, false)...)
	plan = append(plan, cleanup...)
	if normalEnd != 177 || len(plan) != 190 || len(putIndices) != 4 || len(pageIndices) != 7 {
		t.Fatalf("wrong independent mutation walk: normal=%d total=%d puts=%d pages=%d", normalEnd, len(plan), len(putIndices), len(pageIndices))
	}
	type scenario struct {
		name               string
		at, status         int
		body, header       string
		lost, cancel, pass bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}, {name: "lost-first-committed-write", at: putIndices[0], lost: true}, {name: "lost-last-committed-write", at: putIndices[3], lost: true}}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 13 {
			scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
		}
		if v.status == 200 {
			scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
		}
		if v.status == 404 {
			scenarios = append(scenarios,
				scenario{name: "accepted-decision-" + strconv.Itoa(at), at: at, status: 200, body: response("iam", v.action, ""), pass: at == normalEnd+2},
				scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
				scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 500, body: v.body},
				scenario{name: "invalid-header-" + strconv.Itoa(at), at: at, status: 404, body: v.body, header: "invalid-header"},
				scenario{name: "overlong-message-" + strconv.Itoa(at), at: at, status: 404, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "<Message>"+strings.Repeat("x", 1025)+"</Message>", 1)})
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
			for field, change := range [][2]string{{"<member>read</member>", ""}, {"<member>deny</member>", ""}, {"<member>m-pagination</member>", ""}, {"<member>z-pagination</member>", ""}, {"<member>deny</member><member>m-pagination</member>", "<member>m-pagination</member><member>deny</member>"}, {"<member>read</member>", "<member>read</member><member>read</member>"}, {"<member>bootstrap-admin</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}} {
				if change[0] == "</IsTruncated>" && strings.Contains(v.body, "<IsTruncated>true</IsTruncated>") {
					continue
				}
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
			for field, change := range [][2]string{{"<Status>Active", "<Status>Inactive"}, {"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<UserName>", "<UserName>changed-"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {rootDate.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<IsTruncated>false", "<IsTruncated>true"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}, {"<AccessKeyMetadata>", "<AccessKeyMetadata>" + metadata(name, firstKey, date)}} {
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

	for _, at := range []int{pageIndices[1], pageIndices[3]} {
		for _, marker := range []string{"after-deny", "after-middle"} {
			if at == pageIndices[1] && marker == "after-middle" {
				continue
			}
			body := strings.Replace(plan[at].body, "<Marker>"+map[int]string{pageIndices[1]: "after-middle", pageIndices[3]: "after-read"}[at]+"</Marker>", "<Marker>"+marker+"</Marker>", 1)
			scenarios = append(scenarios, scenario{name: "repeated-discovery-marker-" + strconv.Itoa(at) + "-" + marker, at: at, status: 200, body: body})
		}
	}
	for _, at := range pageIndices {
		if strings.Contains(plan[at].body, "<IsTruncated>true</IsTruncated>") {
			markerXML := "<Marker>" + strings.Split(strings.Split(plan[at].body, "<Marker>")[1], "</Marker>")[0] + "</Marker>"
			for index, change := range [][2]string{{markerXML, "<Marker></Marker>"}, {markerXML, ""}} {
				scenarios = append(scenarios, scenario{name: "missing-next-marker-" + strconv.Itoa(at) + "-" + strconv.Itoa(index), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
			}
		}
		scenarios = append(scenarios, scenario{name: "wrong-walk-member-" + strconv.Itoa(at), at: at, status: 200, body: strings.Replace(plan[at].body, "<PolicyNames>", "<PolicyNames><member>unexpected</member>", 1)})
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
					if tc.at >= 13 {
						finalStart = len(steps)
						steps = append(steps, cleanup...)
					}
				}
				if tc.at >= normalEnd+4 {
					steps = steps[:tc.at+1]
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected or unbounded user-policy mutation request")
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
					t.Fatalf("request %d differs from independent policy-mutation oracle", at)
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

			bootstrap := aws.Credentials{AccessKeyID: rootKey, SecretAccessKey: strings.Repeat("r", 40)}
			config := func(c aws.Credentials) aws.Config {
				return aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}
			}
			admin := iam.NewFromConfig(config(bootstrap), func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			identity := sts.NewFromConfig(config(aws.Credentials{AccessKeyID: firstKey, SecretAccessKey: *key.SecretAccessKey}), func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			passed := checkUserPolicyMutationWalk(ctx, admin, identity, bootstrap, bundle, users, key, original)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong user-policy mutation result, bound or restoration")
			}
		})
	}
}

func TestUserPolicyMutationWalkPreflightGuards(t *testing.T) {
	for _, mode := range []string{"missing-admin", "missing-identity", "missing-account", "missing-user", "empty-user-name", "duplicate-users", "case-fold-users", "missing-user-id", "missing-user-date", "foreign-user", "unsupported-user", "missing-key", "inactive-key", "wrong-key-user", "missing-key-date", "missing-key-secret", "key-is-bootstrap", "short-bootstrap-key", "short-bootstrap-secret", "bootstrap-token", "missing-policy", "wrong-first-name", "wrong-second-name", "invalid-json", "nonobject", "invalid-utf8", "invalid-range", "model-overflow", "no-quota-room"} {
		t.Run(mode, func(t *testing.T) {
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			known := func(name, id string) types.User {
				return types.User{UserName: aws.String(name), UserId: aws.String(id), Arn: aws.String("arn:aws:iam::123456789012:user/" + name), Path: aws.String("/"), CreateDate: &date}
			}
			users := []types.User{known("bootstrap", "id-bootstrap"), known("probe-user", "id-user")}
			key := &types.AccessKey{UserName: users[1].UserName, AccessKeyId: aws.String(strings.Repeat("A", 20)), SecretAccessKey: aws.String(strings.Repeat("a", 40)), Status: types.StatusTypeActive, CreateDate: &date}
			bootstrap := aws.Credentials{AccessKeyID: strings.Repeat("R", 20), SecretAccessKey: strings.Repeat("r", 40)}
			original := []knownPolicy{{"deny", `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:GetUser","Resource":"*"}}`}, {"read", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}}`}}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid mutation-walk preflight reached transport")
				return nil, context.Canceled
			})}
			config := aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return bootstrap, nil })}
			admin := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			config.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: *key.AccessKeyId, SecretAccessKey: *key.SecretAccessKey}, nil
			})
			identity := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			switch mode {
			case "missing-admin":
				admin = nil
			case "missing-identity":
				identity = nil
			case "missing-account":
				bundle.Account = ""
			case "missing-user":
				users = users[:1]
			case "empty-user-name":
				users[0].UserName = nil
			case "duplicate-users":
				users[0] = users[1]
			case "case-fold-users":
				users[0] = known("PROBE-USER", "id-bootstrap")
			case "missing-user-id":
				users[1].UserId = nil
			case "missing-user-date":
				users[0].CreateDate = nil
			case "foreign-user":
				users[0].Arn = aws.String("arn:aws:iam::999999999999:user/bootstrap")
			case "unsupported-user":
				users[1].PasswordLastUsed = &date
			case "missing-key":
				key = nil
			case "inactive-key":
				key.Status = types.StatusTypeInactive
			case "wrong-key-user":
				key.UserName = users[0].UserName
			case "missing-key-date":
				key.CreateDate = nil
			case "missing-key-secret":
				key.SecretAccessKey = nil
			case "key-is-bootstrap":
				key.AccessKeyId = aws.String(bootstrap.AccessKeyID)
			case "short-bootstrap-key":
				bootstrap.AccessKeyID = "short"
			case "short-bootstrap-secret":
				bootstrap.SecretAccessKey = "short"
			case "bootstrap-token":
				bootstrap.SessionToken = "unexpected"
			case "missing-policy":
				original = original[:1]
			case "wrong-first-name":
				original[0].name = "other"
			case "wrong-second-name":
				original[1].name = "other"
			case "invalid-json":
				original[0].text = "{bad}"
			case "nonobject":
				original[1].text = "null"
			case "invalid-utf8":
				original[1].text = "{\xff}"
			case "invalid-range":
				original[0].text = `{"Id":"☃"}`
			case "model-overflow":
				original[0].text = strings.Repeat(" ", 131073) + original[0].text
			case "no-quota-room":
				original[0].text = `{"Id":"` + strings.Repeat("x", 2048) + `"}`
			}
			if checkUserPolicyMutationWalk(context.Background(), admin, identity, bootstrap, bundle, users, key, original) {
				t.Fatal("invalid preflight passed")
			}
		})
	}
}
