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

func TestRolePolicyPaginationPageRegressions(t *testing.T) {
	valid := &iam.ListRolePoliciesOutput{PolicyNames: []string{"read", "second"}, IsTruncated: true, Marker: aws.String("opaque")}
	if !rolePolicyListFields(valid, []string{"read", "second"}, true) || !rolePolicyListFields(&iam.ListRolePoliciesOutput{}, nil, false) || rolePolicyListFields(nil, nil, false) {
		t.Fatal("IAM-PAGE-001: valid/missing role policy page handling failed")
	}
	for _, names := range [][]string{{"second", "read"}, {"read", "read"}, {"read"}, {"read", "second", "extra"}} {
		got := *valid
		got.PolicyNames = names
		if rolePolicyListFields(&got, []string{"read", "second"}, true) {
			t.Fatal("IAM-PAGE-001: incorrect policy membership/order accepted")
		}
	}
	for _, marker := range []*string{nil, aws.String("")} {
		got := *valid
		got.Marker = marker
		if rolePolicyListFields(&got, []string{"read", "second"}, true) {
			t.Fatal("IAM-PAGE-001: missing next policy marker accepted")
		}
	}
	for _, marker := range []*string{aws.String(""), aws.String("extra")} {
		got := *valid
		got.IsTruncated = false
		got.Marker = marker
		if rolePolicyListFields(&got, []string{"read", "second"}, false) {
			t.Fatal("IAM-PAGE-001: final policy marker accepted")
		}
	}
	got := *valid
	got.IsTruncated = false
	if rolePolicyListFields(&got, []string{"read", "second"}, true) {
		t.Fatal("IAM-PAGE-001: incorrect truncation accepted")
	}
}

func TestRolePolicyPaginationSDKSequenceAndCleanup(t *testing.T) {
	const role = "policy-fixture"
	const id = "0123456789abcdef0123456789abcdef"
	deny := `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:GetRole","Resource":"*"}}`
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}}`
	original := []knownPolicy{{"read", deny}, {"second", read}}
	response := func(action, body string) string {
		if body != "" {
			body = "<" + action + "Result>" + body + "</" + action + "Result>"
		}
		return "<" + action + `Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/">` + body + "<ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	policy := func(name, document string) string {
		return response("GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>"+name+"</PolicyName><PolicyDocument>"+url.QueryEscape(document)+"</PolicyDocument>")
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
		return response("ListRolePolicies", body)
	}
	type step struct {
		action string
		params map[string]string
		status int
		body   string
	}
	list := func(size, marker string, names []string, more bool, next string) step {
		params := map[string]string{"RoleName": role}
		if size != "" {
			params["MaxItems"] = size
		}
		if marker != "" {
			params["Marker"] = marker
		}
		return step{"ListRolePolicies", params, 200, page(names, more, next)}
	}
	get := func(name, document string) step {
		return step{"GetRolePolicy", map[string]string{"RoleName": role, "PolicyName": name}, 200, policy(name, document)}
	}
	missing := syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	tempMissing := step{"GetRolePolicy", map[string]string{"RoleName": role, "PolicyName": "z-pagination"}, 404, missing}
	deleteTemp := step{"DeleteRolePolicy", map[string]string{"RoleName": role, "PolicyName": "z-pagination"}, 200, response("DeleteRolePolicy", "")}
	plan := []step{
		list("1000", "", []string{"read", "second"}, false, ""), get("read", deny), get("second", read), tempMissing,
		{"PutRolePolicy", map[string]string{"RoleName": role, "PolicyName": "z-pagination", "PolicyDocument": read}, 200, response("PutRolePolicy", "")},
		get("z-pagination", read),
		list("1", "", []string{"read"}, true, "first"), list("1", "first", []string{"second"}, true, "second"), list("1", "second", []string{"z-pagination"}, false, ""),
		list("", "", []string{"read", "second", "z-pagination"}, false, ""), list("1000", "", []string{"read", "second", "z-pagination"}, false, ""),
		{"ListRolePolicies", map[string]string{"RoleName": "other-fixture", "Marker": "first"}, 400, validation},
		{"ListRolePolicies", map[string]string{"RoleName": role, "Marker": "first!"}, 400, validation},
		{"ListRoles", map[string]string{"Marker": "first"}, 400, validation},
		{"ListRolePolicies", map[string]string{"RoleName": role, "MaxItems": "0"}, 400, validation},
		{"ListRolePolicies", map[string]string{"RoleName": role, "MaxItems": "1001"}, 400, validation},
		deleteTemp, tempMissing, list("", "second", nil, false, ""),
		{"DeleteRolePolicy", map[string]string{"RoleName": role, "PolicyName": "z-pagination"}, 404, missing},
		list("1000", "", []string{"read", "second"}, false, ""), get("read", deny), get("second", read),
	}
	for _, scenario := range []string{
		"valid", "initial-inventory", "initial-document", "preexisting-name", "lost-put", "failed-put", "temporary-document",
		"wrong-first", "wrong-next", "repeated-marker", "missing-marker", "wrong-final", "final-marker", "default-missing", "maximum-reordered",
		"changed-role-error", "altered-marker-error", "wrong-action-error", "zero-size-error", "upper-size-error", "delete-failed", "deleted-readable",
		"empty-nonempty", "empty-marker", "cleanup-failed", "already-removed", "restoration-names", "restoration-document", "caller-canceled",
	} {
		t.Run(scenario, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			stop := -1
			switch scenario {
			case "initial-inventory":
				steps[0].body = page([]string{"second", "read"}, false, "")
				stop = 0
			case "initial-document":
				steps[1].body = policy("read", read)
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
				steps[6].body = page([]string{"second"}, true, "first")
				stop = 6
			case "wrong-next":
				steps[7].body = page([]string{"read"}, true, "second")
				stop = 7
			case "repeated-marker":
				steps[7].body = page([]string{"second"}, true, "first")
				stop = 7
			case "missing-marker":
				steps[6].body = page([]string{"read"}, true, "")
				stop = 6
			case "wrong-final":
				steps[8].body = page([]string{"second"}, false, "")
				stop = 8
			case "final-marker":
				steps[8].body = page([]string{"z-pagination"}, false, "extra")
				stop = 8
			case "default-missing":
				steps[9].body = page([]string{"read", "second"}, false, "")
				stop = 9
			case "maximum-reordered":
				steps[10].body = page([]string{"second", "read", "z-pagination"}, false, "")
				stop = 10
			case "changed-role-error":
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
				steps[20].body = page([]string{"read", "second", "z-pagination"}, false, "")
			case "restoration-document":
				steps[21].body = policy("read", read)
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
					t.Fatal("IAM-PAGE-001: unexpected or unbounded role policy request")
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
					t.Fatal("IAM-PAGE-001: incorrect role policy request inventory")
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
			if checkRolePolicyPagination(ctx, sdk, role, "other-fixture", original) != (scenario == "valid" || scenario == "already-removed") || index != len(steps) {
				t.Fatal("IAM-PAGE-001: incorrect role policy acceptance, bounded requests or public finalization")
			}
		})
	}
}

func TestRolePolicyMutationWalkSDKSequenceAndCleanup(t *testing.T) {
	const account, id = "123456789012", "0123456789abcdef0123456789abcdef"
	const name, other, sourceName, sessionName = "role-reader", "role-other", "source-user", "reader-session"
	const rootKey, firstKey, heldKey = "RRRRRRRRRRRRRRRRRRRR", "AAAAAAAAAAAAAAAAAAAA", "HHHHHHHHHHHHHHHHHHHH"
	const heldToken = "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	source := types.User{UserName: aws.String(sourceName), UserId: aws.String("id-user"), Arn: aws.String("arn:aws:iam::123456789012:user/source-user"), Path: aws.String("/"), CreateDate: &date}
	key := &types.AccessKey{UserName: source.UserName, AccessKeyId: aws.String(firstKey), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date}
	trust := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::123456789012:user/source-user"}}}`
	peerTrust := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::123456789012:user/bootstrap"}}}`
	roles := []types.Role{
		{RoleName: aws.String(other), RoleId: aws.String("id-other"), Arn: aws.String("arn:aws:iam::123456789012:role/probe/role-other"), Path: aws.String("/probe/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(peerTrust)), Description: aws.String(""), MaxSessionDuration: aws.Int32(3600)},
		{RoleName: aws.String(name), RoleId: aws.String("id-reader"), Arn: aws.String("arn:aws:iam::123456789012:role/probe/role-reader"), Path: aws.String("/probe/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), Description: aws.String("known reader"), MaxSessionDuration: aws.Int32(7200)},
	}
	read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"arn:aws:iam::123456789012:role/probe/role-reader"}}`
	original := []knownPolicy{{"read", read}, {"second", read}}
	const middle, tail = "s-pagination", "z-pagination"
	const document = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`
	response := func(service, action, body string) string {
		return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
	}
	type step struct {
		signer, action string
		params         url.Values
		status         int
		body           string
	}
	roleXML := func(v types.Role) string {
		return "<RoleName>" + *v.RoleName + "</RoleName><RoleId>" + *v.RoleId + "</RoleId><Arn>" + *v.Arn + "</Arn><Path>" + *v.Path + "</Path><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate><AssumeRolePolicyDocument>" + *v.AssumeRolePolicyDocument + "</AssumeRolePolicyDocument><Description>" + *v.Description + "</Description><MaxSessionDuration>" + strconv.Itoa(int(*v.MaxSessionDuration)) + "</MaxSessionDuration>"
	}
	getRole := func(signer string, i int) step {
		return step{signer, "GetRole", url.Values{"RoleName": {*roles[i].RoleName}}, 200, response("iam", "GetRole", "<Role>"+roleXML(roles[i])+"</Role>")}
	}
	get := func(role, policy, text string) step {
		return step{rootKey, "GetRolePolicy", url.Values{"RoleName": {role}, "PolicyName": {policy}}, 200, response("iam", "GetRolePolicy", "<RoleName>"+role+"</RoleName><PolicyName>"+policy+"</PolicyName><PolicyDocument>"+url.QueryEscape(text)+"</PolicyDocument>")}
	}
	listed := func(role string, policies []string, more bool, marker, size string) step {
		body := "<PolicyNames>"
		for _, p := range policies {
			body += "<member>" + p + "</member>"
		}
		body += "</PolicyNames><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
		if marker != "" {
			body += "<Marker>" + marker + "</Marker>"
		}
		params := url.Values{"RoleName": {role}}
		if size != "" {
			params.Set("MaxItems", size)
		}
		return step{rootKey, "ListRolePolicies", params, 200, response("iam", "ListRolePolicies", body)}
	}
	roleList := step{rootKey, "ListRoles", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListRoles", "<Roles><member>"+roleXML(roles[0])+"</member><member>"+roleXML(roles[1])+"</member></Roles><IsTruncated>false</IsTruncated>")}
	identity := func(signer, uid, arn string) step {
		return step{signer, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>"+uid+"</UserId><Arn>"+arn+"</Arn>")}
	}
	ownUser := step{rootKey, "GetUser", url.Values{"UserName": {sourceName}}, 200, response("iam", "GetUser", "<User><UserName>source-user</UserName><UserId>id-user</UserId><Arn>arn:aws:iam::123456789012:user/source-user</Arn><Path>/</Path><CreateDate>"+date.Format(time.RFC3339)+"</CreateDate></User>")}
	ownKeys := step{rootKey, "ListAccessKeys", url.Values{"UserName": {sourceName}}, 200, response("iam", "ListAccessKeys", "<AccessKeyMetadata><member><UserName>source-user</UserName><AccessKeyId>"+firstKey+"</AccessKeyId><Status>Active</Status><CreateDate>"+date.Format(time.RFC3339)+"</CreateDate></member></AccessKeyMetadata><IsTruncated>false</IsTruncated>")}
	emptyUserPolicies := step{rootKey, "ListUserPolicies", url.Values{"UserName": {sourceName}}, 200, response("iam", "ListUserPolicies", "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")}
	state := func(m, z bool) []step {
		names := []string{"read"}
		if m {
			names = append(names, middle)
		}
		names = append(names, "second")
		if z {
			names = append(names, tail)
		}
		steps := []step{roleList, getRole(rootKey, 0), getRole(rootKey, 1), listed(name, names, false, "", "")}
		for _, p := range names {
			doc := document
			if p == "read" || p == "second" {
				doc = read
			}
			steps = append(steps, get(name, p, doc))
		}
		return append(steps, listed(other, nil, false, "", ""), getRole(heldKey, 1), identity(heldKey, "id-reader:reader-session", "arn:aws:sts::123456789012:assumed-role/role-reader/reader-session"), ownUser, ownKeys, emptyUserPolicies, identity(firstKey, "id-user", *source.Arn))
	}
	absent := func(action, policy string) step {
		return step{rootKey, action, url.Values{"RoleName": {name}, "PolicyName": {policy}}, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
	}
	put := func(policy string) step {
		return step{rootKey, "PutRolePolicy", url.Values{"RoleName": {name}, "PolicyName": {policy}, "PolicyDocument": {document}}, 200, response("iam", "PutRolePolicy", "")}
	}
	remove := func(policy string) step {
		return step{rootKey, "DeleteRolePolicy", url.Values{"RoleName": {name}, "PolicyName": {policy}}, 200, response("iam", "DeleteRolePolicy", "")}
	}
	page := func(cursor string, names []string, more bool, next string) step {
		v := listed(name, names, more, next, "1")
		if cursor != "" {
			v.params.Set("Marker", cursor)
		}
		return v
	}
	plan := state(false, false)
	plan = append(plan, absent("GetRolePolicy", middle), absent("GetRolePolicy", tail))
	putIndices := []int{len(plan)}
	plan = append(plan, put(middle))
	plan = append(plan, state(true, false)...)
	putIndices = append(putIndices, len(plan))
	plan = append(plan, put(tail))
	plan = append(plan, state(true, true)...)
	pageIndices := []int{len(plan)}
	plan = append(plan, page("", []string{"read"}, true, "after-read"))
	plan = append(plan, state(true, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-read", []string{middle}, true, "after-middle"))
	plan = append(plan, state(true, true)...)
	plan = append(plan, remove(tail), absent("GetRolePolicy", tail))
	plan = append(plan, state(true, false)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-middle", []string{"second"}, false, ""))
	plan = append(plan, state(true, false)...)
	putIndices = append(putIndices, len(plan))
	plan = append(plan, put(tail))
	plan = append(plan, state(true, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-middle", []string{"second"}, true, "after-second"))
	plan = append(plan, state(true, true)...)
	plan = append(plan, remove(middle), absent("GetRolePolicy", middle))
	plan = append(plan, state(false, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-middle", []string{"second"}, true, "after-second"))
	plan = append(plan, state(false, true)...)
	putIndices = append(putIndices, len(plan))
	plan = append(plan, put(middle))
	plan = append(plan, state(true, true)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-second", []string{tail}, false, ""))
	plan = append(plan, state(true, true)...)
	plan = append(plan, remove(tail), absent("GetRolePolicy", tail))
	plan = append(plan, state(true, false)...)
	pageIndices = append(pageIndices, len(plan))
	plan = append(plan, page("after-second", nil, false, ""))
	plan = append(plan, state(true, false)...)
	normalEnd := len(plan)
	cleanup := []step{remove(middle), absent("GetRolePolicy", middle), absent("DeleteRolePolicy", tail), absent("GetRolePolicy", tail)}
	cleanup = append(cleanup, state(false, false)...)
	plan = append(plan, cleanup...)
	if normalEnd != 235 || len(plan) != 252 || len(putIndices) != 4 || len(pageIndices) != 7 {
		t.Fatalf("wrong independent mutation walk: normal=%d total=%d puts=%d pages=%d", normalEnd, len(plan), len(putIndices), len(pageIndices))
	}

	type scenario struct {
		name               string
		at, status         int
		body, header       string
		lost, cancel, pass bool
	}
	scenarios := []scenario{{name: "valid", at: -1, pass: true}, {name: "lost-first-committed-put", at: putIndices[0], lost: true}, {name: "lost-last-committed-put", at: putIndices[3], lost: true}}
	for at, v := range plan {
		scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
		if at >= 15 {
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
		var changes [][2]string
		switch v.action {
		case "GetRolePolicy":
			changes = [][2]string{{"<RoleName>", "<RoleName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}}
		case "ListRolePolicies", "ListUserPolicies":
			changes = [][2]string{{"<member>read</member>", ""}, {"<member>second</member>", ""}, {"<member>s-pagination</member>", ""}, {"<member>z-pagination</member>", ""}, {"<member>read</member><member>s-pagination</member>", "<member>s-pagination</member><member>read</member>"}, {"<member>second</member>", "<member>second</member><member>second</member>"}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}}
		case "GetRole", "ListRoles":
			for i, known := range roles {
				for field, change := range [][2]string{{*known.RoleName, "changed-name"}, {*known.RoleId, "changed-id"}, {*known.Arn, "changed-arn"}, {"<Path>/probe/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<AssumeRolePolicyDocument>", "<AssumeRolePolicyDocument>changed-"}, {"<Description>", "<Description>changed-"}, {"<MaxSessionDuration>", "<MaxSessionDuration>9"}, {"</RoleId>", "</RoleId><RoleLastUsed><Region>us-east-1</Region></RoleLastUsed>"}, {"</RoleId>", "</RoleId><Tags><member><Key>x</Key><Value>y</Value></member></Tags>"}, {"</RoleId>", "</RoleId><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType></PermissionsBoundary>"}} {
					body := strings.Replace(v.body, roleXML(known), strings.Replace(roleXML(known), change[0], change[1], 1), 1)
					if body != v.body {
						scenarios = append(scenarios, scenario{name: "role-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(i) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
					}
				}
			}
			if v.action == "ListRoles" {
				changes = [][2]string{{"<member>" + roleXML(roles[0]) + "</member>", ""}, {"</Roles>", "<member>" + roleXML(roles[0]) + "</member></Roles>"}, {"<member>" + roleXML(roles[0]) + "</member><member>" + roleXML(roles[1]) + "</member>", "<member>" + roleXML(roles[1]) + "</member><member>" + roleXML(roles[0]) + "</member>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}}
			}
		case "GetUser":
			changes = [][2]string{{"<UserName>", "<UserName>changed-"}, {"<UserId>", "<UserId>changed-"}, {"<Arn>", "<Arn>changed-"}, {"<Path>/</Path>", "<Path>/changed/</Path>"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"</UserId>", "</UserId><PasswordLastUsed>2026-10-05T00:00:00Z</PasswordLastUsed>"}, {"</UserId>", "</UserId><Tags><member><Key>x</Key><Value>y</Value></member></Tags>"}, {"</UserId>", "</UserId><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType></PermissionsBoundary>"}}
		case "ListAccessKeys":
			changes = [][2]string{{"<UserName>", "<UserName>changed-"}, {"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<Status>Active", "<Status>Inactive"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<AccessKeyMetadata>", "<AccessKeyMetadata><member><UserName>unexpected</UserName></member>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"<AccessKeyMetadata><member>", "<AccessKeyMetadata>"}, {"</CreateDate></member>", "</CreateDate>"}}
		case "GetCallerIdentity":
			changes = [][2]string{{account, "999999999999"}, {"<UserId>", "<UserId>changed-"}, {"<Arn>", "<Arn>changed-"}}
		}
		if strings.Contains(v.body, "<IsTruncated>false</IsTruncated>") {
			changes = append(changes, [2]string{"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"})
		}
		for field, change := range changes {
			body := strings.Replace(v.body, change[0], change[1], 1)
			if body != v.body {
				scenarios = append(scenarios, scenario{name: "field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
			}
		}
	}
	for _, at := range []int{pageIndices[1], pageIndices[3]} {
		for _, marker := range []string{"after-read", "after-middle"} {
			if at == pageIndices[1] && marker == "after-middle" {
				continue
			}
			body := strings.Replace(plan[at].body, "<Marker>"+map[int]string{pageIndices[1]: "after-middle", pageIndices[3]: "after-second"}[at]+"</Marker>", "<Marker>"+marker+"</Marker>", 1)
			scenarios = append(scenarios, scenario{name: "repeated-discovery-marker-" + strconv.Itoa(at) + "-" + marker, at: at, status: 200, body: body})
		}
	}
	for _, at := range pageIndices {
		if strings.Contains(plan[at].body, "<IsTruncated>true</IsTruncated>") {
			markerXML := "<Marker>" + strings.Split(strings.Split(plan[at].body, "<Marker>")[1], "</Marker>")[0] + "</Marker>"
			for field, change := range [][2]string{{markerXML, "<Marker></Marker>"}, {markerXML, ""}} {
				scenarios = append(scenarios, scenario{name: "missing-next-marker-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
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
					if tc.at >= 15 {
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
					t.Fatal("unexpected or unbounded role-policy mutation request")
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
				if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+expected.signer+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != map[string]string{heldKey: heldToken}[expected.signer] {
					t.Fatalf("request %d differs from independent role-policy-mutation oracle", at)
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
			heldConfig := config(aws.Credentials{AccessKeyID: heldKey, SecretAccessKey: strings.Repeat("h", 40), SessionToken: heldToken})
			session := iam.NewFromConfig(heldConfig, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			sessionIdentity := sts.NewFromConfig(heldConfig, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			passed := checkRolePolicyMutationWalk(ctx, admin, session, identity, sessionIdentity, bundle, source, key, roles, original, sessionName)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong role-policy mutation result, bound or restoration")
			}
		})
	}
}

func TestRolePolicyMutationWalkPreflightGuards(t *testing.T) {
	for _, mode := range []string{"missing-admin", "missing-session", "missing-source-identity", "missing-session-identity", "missing-account", "missing-session-name", "missing-role", "empty-role-name", "duplicate-roles", "case-fold-roles", "missing-role-id", "missing-role-date", "foreign-role", "invalid-trust", "missing-duration", "invalid-duration", "unsupported-role", "empty-source-name", "missing-source-id", "missing-source-date", "foreign-source", "unsupported-source", "missing-key", "inactive-key", "wrong-key-user", "missing-key-date", "missing-key-secret", "missing-policy", "wrong-first-name", "wrong-second-name", "invalid-json", "nonobject", "invalid-utf8", "invalid-range", "model-overflow", "no-quota-room"} {
		t.Run(mode, func(t *testing.T) {
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
			source := types.User{UserName: aws.String("source-user"), UserId: aws.String("id-user"), Arn: aws.String("arn:aws:iam::123456789012:user/source-user"), Path: aws.String("/"), CreateDate: &date}
			key := &types.AccessKey{UserName: source.UserName, AccessKeyId: aws.String(strings.Repeat("A", 20)), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date}
			trust := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::123456789012:user/source-user"}}}`
			known := func(name, id string) types.Role {
				return types.Role{RoleName: aws.String(name), RoleId: aws.String(id), Arn: aws.String("arn:aws:iam::123456789012:role/probe/" + name), Path: aws.String("/probe/"), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), Description: aws.String("known role"), MaxSessionDuration: aws.Int32(7200)}
			}
			roles := []types.Role{known("role-other", "id-other"), known("role-reader", "id-reader")}
			read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"arn:aws:iam::123456789012:role/probe/role-reader"}}`
			original := []knownPolicy{{"read", read}, {"second", read}}
			sessionName := "reader-session"
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid role-policy mutation preflight reached transport")
				return nil, context.Canceled
			})}
			config := aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: strings.Repeat("R", 20), SecretAccessKey: strings.Repeat("r", 40)}, nil
			})}
			admin := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			session := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			sourceIdentity := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			sessionIdentity := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			switch mode {
			case "missing-admin":
				admin = nil
			case "missing-session":
				session = nil
			case "missing-source-identity":
				sourceIdentity = nil
			case "missing-session-identity":
				sessionIdentity = nil
			case "missing-account":
				bundle.Account = ""
			case "missing-session-name":
				sessionName = ""
			case "missing-role":
				roles = roles[:1]
			case "empty-role-name":
				roles[0].RoleName = nil
			case "duplicate-roles":
				roles[0] = roles[1]
			case "case-fold-roles":
				roles[0] = known("ROLE-READER", "id-other")
			case "missing-role-id":
				roles[1].RoleId = nil
			case "missing-role-date":
				roles[0].CreateDate = nil
			case "foreign-role":
				roles[0].Arn = aws.String("arn:aws:iam::999999999999:role/probe/role-other")
			case "invalid-trust":
				roles[1].AssumeRolePolicyDocument = aws.String("%invalid")
			case "missing-duration":
				roles[1].MaxSessionDuration = nil
			case "invalid-duration":
				roles[0].MaxSessionDuration = aws.Int32(43201)
			case "unsupported-role":
				roles[1].RoleLastUsed = &types.RoleLastUsed{Region: aws.String("us-east-1")}
			case "empty-source-name":
				source.UserName = nil
			case "missing-source-id":
				source.UserId = nil
			case "missing-source-date":
				source.CreateDate = nil
			case "foreign-source":
				source.Arn = aws.String("arn:aws:iam::999999999999:user/source-user")
			case "unsupported-source":
				source.PasswordLastUsed = &date
			case "missing-key":
				key = nil
			case "inactive-key":
				key.Status = types.StatusTypeInactive
			case "wrong-key-user":
				key.UserName = aws.String("other-user")
			case "missing-key-date":
				key.CreateDate = nil
			case "missing-key-secret":
				key.SecretAccessKey = nil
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
				original[0].text = `{"Id":"` + strings.Repeat("x", 10240) + `"}`
			}
			if checkRolePolicyMutationWalk(context.Background(), admin, session, sourceIdentity, sessionIdentity, bundle, source, key, roles, original, sessionName) {
				t.Fatal("invalid role-policy mutation preflight passed")
			}
		})
	}
}
