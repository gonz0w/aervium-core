// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func TestKeyPaginationSDKSequence(t *testing.T) {
	const name = "key-fixture"
	const id = "0123456789abcdef0123456789abcdef"
	date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	first := types.AccessKey{UserName: aws.String(name), AccessKeyId: aws.String("AAAAAAAAAAAAAAAAAAAA"), SecretAccessKey: aws.String(strings.Repeat("a", 40)), Status: types.StatusTypeActive, CreateDate: &date}
	last := first
	last.AccessKeyId = aws.String("ZZZZZZZZZZZZZZZZZZZZ")
	last.SecretAccessKey = aws.String(strings.Repeat("z", 40))
	firstBefore, lastBefore := first, last
	page := func(keys []types.AccessKey, more bool, marker string) string {
		body := "<AccessKeyMetadata>"
		for _, key := range keys {
			body += "<member><UserName>" + aws.ToString(key.UserName) + "</UserName><AccessKeyId>" + aws.ToString(key.AccessKeyId) + "</AccessKeyId><Status>" + string(key.Status) + "</Status><CreateDate>" + key.CreateDate.Format(time.RFC3339) + "</CreateDate></member>"
		}
		body += "</AccessKeyMetadata><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
		if marker != "" {
			body += "<Marker>" + marker + "</Marker>"
		}
		return `<ListAccessKeysResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListAccessKeysResult>` + body + "</ListAccessKeysResult><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></ListAccessKeysResponse>"
	}
	type step struct {
		action, signer string
		params         map[string]string
		status         int
		body           string
	}
	list := func(signer, user, size, marker string, keys []types.AccessKey, more bool, next string) step {
		params := map[string]string{}
		if user != "" {
			params["UserName"] = user
		}
		if size != "" {
			params["MaxItems"] = size
		}
		if marker != "" {
			params["Marker"] = marker
		}
		return step{"ListAccessKeys", signer, params, 200, page(keys, more, next)}
	}
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	negative := func(action string, params map[string]string) step {
		return step{action, "ADMIN", params, 400, validation}
	}
	plan := []step{
		list("ADMIN", name, "1", "", []types.AccessKey{first}, true, "opaque"),
		list("USER", "", "1", "opaque", []types.AccessKey{last}, false, ""),
		list("ADMIN", name, "", "", []types.AccessKey{first, last}, false, ""),
		list("USER", "", "", "", []types.AccessKey{first, last}, false, ""),
		list("ADMIN", name, "1000", "", []types.AccessKey{first, last}, false, ""),
		list("USER", "", "1000", "", []types.AccessKey{first, last}, false, ""),
		negative("ListAccessKeys", map[string]string{"UserName": "bootstrap", "Marker": "opaque"}),
		negative("ListAccessKeys", map[string]string{"UserName": name, "Marker": "opaque!"}),
		negative("ListAccessKeys", map[string]string{"UserName": name, "Marker": "corrupt"}),
		negative("ListAccessKeys", map[string]string{"UserName": name, "MaxItems": "0"}),
		negative("ListAccessKeys", map[string]string{"UserName": name, "MaxItems": "1001"}),
		negative("ListUserPolicies", map[string]string{"UserName": name, "Marker": "opaque"}),
		list("ADMIN", name, "", "", []types.AccessKey{first, last}, false, ""),
	}
	type scenario struct {
		name      string
		at        int
		status    int
		body      string
		transport bool
		canceled  bool
	}
	scenarios := []scenario{
		{name: "valid", at: -1},
		{name: "wrong-first", at: 0, status: 200, body: page([]types.AccessKey{last}, true, "opaque")},
		{name: "missing-next-marker", at: 0, status: 200, body: page([]types.AccessKey{first}, true, "")},
		{name: "wrong-next", at: 1, status: 200, body: page([]types.AccessKey{first}, false, "")},
		{name: "final-marker", at: 1, status: 200, body: page([]types.AccessKey{last}, false, "extra")},
		{name: "truncated-final", at: 1, status: 200, body: page([]types.AccessKey{last}, true, "again")},
		{name: "default-incomplete", at: 2, status: 200, body: page([]types.AccessKey{first}, false, "")},
		{name: "omitted-user-wrong-target", at: 3, status: 200, body: strings.ReplaceAll(page([]types.AccessKey{first, last}, false, ""), name, "bootstrap")},
		{name: "maximum-reordered", at: 4, status: 200, body: page([]types.AccessKey{last, first}, false, "")},
		{name: "omitted-maximum-duplicate", at: 5, status: 200, body: page([]types.AccessKey{first, first}, false, "")},
		{name: "changed-user-accepted", at: 6, status: 200, body: page(nil, false, "")},
		{name: "altered-marker-accepted", at: 7, status: 200, body: page(nil, false, "")},
		{name: "corrupt-marker-wrong-code", at: 8, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)},
		{name: "zero-size-wrong-status", at: 9, status: 403, body: validation},
		{name: "upper-size-accepted", at: 10, status: 200, body: page([]types.AccessKey{first, last}, false, "")},
		{name: "wrong-action-wrong-code", at: 11, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)},
		{name: "final-inventory-changed", at: 12, status: 200, body: page([]types.AccessKey{first}, false, "")},
		{name: "final-status-changed", at: 12, status: 200, body: strings.Replace(page([]types.AccessKey{first, last}, false, ""), "<Status>Active</Status>", "<Status>Inactive</Status>", 1)},
		{name: "first-metadata-corrupt", at: 0, status: 200, body: strings.Replace(page([]types.AccessKey{first}, true, "opaque"), "2026-10-05", "2026-10-06", 1)},
		{name: "transport-failure", at: 2, transport: true},
		{name: "caller-canceled", at: 1, transport: true, canceled: true},
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			if tc.at >= 0 {
				steps = steps[:tc.at+1]
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("IAM-PAGE-001: unexpected or unbounded key request")
				}
				at := index
				expected := steps[index]
				index++
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal("IAM-PAGE-001: unreadable synthetic request")
				}
				values, err := url.ParseQuery(string(data))
				if err != nil || values.Get("Action") != expected.action || values.Get("Version") != "2010-05-08" || len(values) != len(expected.params)+2 {
					t.Fatal("IAM-PAGE-001: incorrect key request inventory")
				}
				for key, value := range expected.params {
					if len(values[key]) != 1 || values.Get(key) != value {
						t.Fatal("IAM-PAGE-001: user/size/cursor not forwarded exactly")
					}
				}
				if !strings.Contains(r.Header.Get("Authorization"), "Credential="+expected.signer+"/") {
					t.Fatal("IAM-PAGE-001: omitted-user request used wrong authenticated client")
				}
				if tc.transport && at == tc.at {
					if tc.canceled {
						cancel()
						return nil, context.Canceled
					}
					return nil, context.DeadlineExceeded
				}
				return &http.Response{StatusCode: expected.status, Header: http.Header{"X-Amzn-Requestid": {id}}, Body: io.NopCloser(strings.NewReader(expected.body)), Request: r}, nil
			})}
			sdk := func(signer string) *iam.Client {
				return iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: signer, SecretAccessKey: "synthetic-only-secret"}, nil
				})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			}
			if checkKeyPagination(ctx, sdk("ADMIN"), sdk("USER"), name, &first, &last) != (tc.name == "valid") || index != len(steps) {
				t.Fatal("IAM-PAGE-001: wrong key acceptance or request bound")
			}
			if !reflect.DeepEqual(first, firstBefore) || !reflect.DeepEqual(last, lastBefore) {
				t.Fatal("IAM-PAGE-001: expected metadata mutated")
			}
		})
	}
	for _, tc := range []struct {
		name        string
		first, last *types.AccessKey
	}{
		{"missing-first", nil, &last}, {"missing-last", &first, nil}, {"duplicate-id", &first, &first}, {"unsorted", &last, &first},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if checkKeyPagination(context.Background(), nil, nil, name, tc.first, tc.last) {
				t.Fatal("IAM-PAGE-001: invalid key fixture accepted")
			}
		})
	}
}

func TestEmptyKeySDKPages(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	empty := `<ListAccessKeysResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListAccessKeysResult><AccessKeyMetadata></AccessKeyMetadata><IsTruncated>false</IsTruncated></ListAccessKeysResult><ResponseMetadata><RequestId>` + id + `</RequestId></ResponseMetadata></ListAccessKeysResponse>`
	for _, tc := range []struct {
		name   string
		at     int
		body   string
		status int
	}{
		{"valid", -1, empty, 200},
		{"default-has-key", 0, strings.Replace(empty, "</AccessKeyMetadata>", "<member><UserName>fixture</UserName></member></AccessKeyMetadata>", 1), 200},
		{"maximum-has-key", 1, strings.Replace(empty, "</AccessKeyMetadata>", "<member><UserName>fixture</UserName></member></AccessKeyMetadata>", 1), 200},
		{"default-truncated", 0, strings.Replace(empty, "<IsTruncated>false", "<IsTruncated>true", 1), 200},
		{"maximum-marker", 1, strings.Replace(empty, "</ListAccessKeysResult>", "<Marker>extra</Marker></ListAccessKeysResult>", 1), 200},
		{"default-error", 0, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id), 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= 2 {
					t.Fatal("IAM-KEY-001: unbounded empty-list requests")
				}
				data, _ := io.ReadAll(r.Body)
				values, err := url.ParseQuery(string(data))
				size := ""
				if index == 1 {
					size = "1000"
				}
				if err != nil || values.Get("Action") != "ListAccessKeys" || values.Get("UserName") != "fixture" || values.Get("MaxItems") != size || len(values) != 3+index {
					t.Fatal("IAM-KEY-001: incorrect empty-list request")
				}
				body, status := empty, 200
				if index == tc.at {
					body, status = tc.body, tc.status
				}
				index++
				return &http.Response{StatusCode: status, Header: http.Header{"X-Amzn-Requestid": {id}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})}
			sdk := iam.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret"}, nil
			})}, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:1") })
			wantCount := 2
			if tc.at >= 0 {
				wantCount = tc.at + 1
			}
			if checkEmptyKeys(context.Background(), sdk, "fixture") != (tc.at < 0) || index != wantCount {
				t.Fatal("IAM-KEY-001: corrupt empty page accepted or wrong request bound")
			}
		})
	}
}

func TestKeyMutationWalkSDKSequenceAndCleanup(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		for _, before := range []bool{false, true} {
			t.Run(fmt.Sprintf("reverse-%t-before-%t", reverse, before), func(t *testing.T) {
				const account, id = "123456789012", "0123456789abcdef0123456789abcdef"
				const name, ownedName = "probe-user", "probe-user-keypages"
				const rootID, sourceID, rotationID = "RRRRRRRRRRRRRRRRRRRR", "BBBBBBBBBBBBBBBBBBBB", "CCCCCCCCCCCCCCCCCCCC"
				const lowID, highID = "AAAAAAAAAAAAAAAAAAAA", "ZZZZZZZZZZZZZZZZZZZZ"
				replacementID := "MMMMMMMMMMMMMMMMMMMM"
				if before {
					replacementID = "00000000000000000000"
				}
				date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
				rootDate := date.Add(-time.Hour)
				knownUser := func(n, uid, path string) types.User {
					return types.User{UserName: aws.String(n), UserId: aws.String(uid), Arn: aws.String("arn:aws:iam::" + account + ":user" + path + n), Path: aws.String(path), CreateDate: &date}
				}
				users := []types.User{knownUser("bootstrap", "root-user", "/"), knownUser(name, "probe-id", "/probe/")}
				owned := knownUser(ownedName, "owned-id", "/")
				fullKey := func(n, key, secret string) *types.AccessKey {
					return &types.AccessKey{UserName: aws.String(n), AccessKeyId: aws.String(key), SecretAccessKey: aws.String(strings.Repeat(secret, 40)), Status: types.StatusTypeActive, CreateDate: &date}
				}
				keys := []*types.AccessKey{fullKey(name, sourceID, "b"), fullKey(name, rotationID, "c")}
				low, high, replacement := fullKey(ownedName, lowID, "a"), fullKey(ownedName, highID, "z"), fullKey(ownedName, replacementID, "m")
				allocated := []*types.AccessKey{low, high, replacement}
				if reverse {
					allocated[0], allocated[1] = allocated[1], allocated[0]
				}
				read := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["iAm:gEtUsEr","iam:CreateAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:DeleteAccessKey"],"Resource":"arn:aws:iam::123456789012:user/probe/probe-user"}}`
				rootText := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`
				original := []knownPolicy{{"read", read}}
				response := func(service, action, body string) string {
					return "<" + action + `Response xmlns="` + queryNamespace(service) + `"><` + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata></" + action + "Response>"
				}
				userXML := func(v types.User) string {
					return "<UserName>" + *v.UserName + "</UserName><UserId>" + *v.UserId + "</UserId><Arn>" + *v.Arn + "</Arn><Path>" + *v.Path + "</Path><CreateDate>" + v.CreateDate.Format(time.RFC3339) + "</CreateDate>"
				}
				type step struct {
					signer, action string
					params         url.Values
					status         int
					body           string
				}
				getPolicy := func(n, p, doc string) step {
					return step{rootID, "GetUserPolicy", url.Values{"UserName": {n}, "PolicyName": {p}}, 200, response("iam", "GetUserPolicy", "<UserName>"+n+"</UserName><PolicyName>"+p+"</PolicyName><PolicyDocument>"+url.QueryEscape(doc)+"</PolicyDocument>")}
				}
				policyList := func(n string, names []string) step {
					body := "<PolicyNames>"
					for _, p := range names {
						body += "<member>" + p + "</member>"
					}
					return step{rootID, "ListUserPolicies", url.Values{"UserName": {n}}, 200, response("iam", "ListUserPolicies", body+"</PolicyNames><IsTruncated>false</IsTruncated>")}
				}
				type meta struct {
					key    *types.AccessKey
					status types.StatusType
				}
				keyXML := func(k *types.AccessKey, status types.StatusType) string {
					return "<UserName>" + *k.UserName + "</UserName><AccessKeyId>" + *k.AccessKeyId + "</AccessKeyId><Status>" + string(status) + "</Status><CreateDate>" + k.CreateDate.Format(time.RFC3339) + "</CreateDate>"
				}
				keyList := func(n string, want []meta, size, cursor string, more bool, next string) step {
					body := "<AccessKeyMetadata>"
					for _, k := range want {
						body += "<member>" + keyXML(k.key, k.status) + "</member>"
					}
					body += "</AccessKeyMetadata><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
					if next != "" {
						body += "<Marker>" + next + "</Marker>"
					}
					params := url.Values{"UserName": {n}}
					if size != "" {
						params.Set("MaxItems", size)
					}
					if cursor != "" {
						params.Set("Marker", cursor)
					}
					return step{rootID, "ListAccessKeys", params, 200, response("iam", "ListAccessKeys", body)}
				}
				rootKey := fullKey("bootstrap", rootID, "r")
				rootKey.CreateDate = &rootDate
				rootPolicy := getPolicy("bootstrap", "bootstrap-admin", rootText)
				rootKeys := keyList("bootstrap", []meta{{rootKey, types.StatusTypeActive}}, "", "", false, "")
				userList := func(include bool) step {
					body := "<Users><member>" + userXML(users[0]) + "</member><member>" + userXML(users[1]) + "</member>"
					if include {
						body += "<member>" + userXML(owned) + "</member>"
					}
					return step{rootID, "ListUsers", url.Values{"MaxItems": {"1000"}}, 200, response("iam", "ListUsers", body+"</Users><IsTruncated>false</IsTruncated>")}
				}
				identity := func(signer string) step {
					return step{signer, "GetCallerIdentity", url.Values{}, 200, response("sts", "GetCallerIdentity", "<Account>"+account+"</Account><UserId>probe-id</UserId><Arn>"+*users[1].Arn+"</Arn>")}
				}
				state := func(include bool, temp []meta) []step {
					steps := []step{userList(include), keyList(name, []meta{{keys[0], types.StatusTypeActive}, {keys[1], types.StatusTypeActive}}, "", "", false, ""), rootKeys, policyList(name, []string{"read"}), getPolicy(name, "read", read), policyList("bootstrap", []string{"bootstrap-admin"}), rootPolicy, identity(sourceID), identity(rotationID), {sourceID, "GetUser", url.Values{}, 200, response("iam", "GetUser", "<User>"+userXML(users[1])+"</User>")}}
					if include {
						steps = append(steps, keyList(ownedName, temp, "", "", false, ""), policyList(ownedName, nil))
					}
					return steps
				}
				missing := func(action string, params url.Values) step {
					return step{rootID, action, params, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", id)}
				}
				createUser := step{rootID, "CreateUser", url.Values{"UserName": {ownedName}}, 200, response("iam", "CreateUser", "<User>"+userXML(owned)+"</User>")}
				createKey := func(k *types.AccessKey) step {
					return step{rootID, "CreateAccessKey", url.Values{"UserName": {ownedName}}, 200, response("iam", "CreateAccessKey", "<AccessKey>"+keyXML(k, types.StatusTypeActive)+"<SecretAccessKey>"+*k.SecretAccessKey+"</SecretAccessKey></AccessKey>")}
				}
				update := func(k *types.AccessKey, status types.StatusType) step {
					return step{rootID, "UpdateAccessKey", url.Values{"UserName": {ownedName}, "AccessKeyId": {*k.AccessKeyId}, "Status": {string(status)}}, 200, response("iam", "UpdateAccessKey", "")}
				}
				remove := func(k *types.AccessKey) step {
					return step{rootID, "DeleteAccessKey", url.Values{"UserName": {ownedName}, "AccessKeyId": {*k.AccessKeyId}}, 200, response("iam", "DeleteAccessKey", "")}
				}
				page := func(want []meta, first bool) step {
					marker, next := "after-low", ""
					if first {
						marker, next = "", "after-low"
					}
					return keyList(ownedName, want, "1", marker, first, next)
				}
				active, inactive := types.StatusTypeActive, types.StatusTypeInactive
				plan := append([]step{rootPolicy, rootKeys}, state(false, nil)...)
				plan = append(plan, missing("GetUser", url.Values{"UserName": {ownedName}}))
				plan = append(plan, createUser)
				plan = append(plan, state(true, nil)...)
				createIndices := []int{len(plan)}
				plan = append(plan, createKey(allocated[0]))
				plan = append(plan, state(true, []meta{{allocated[0], active}})...)
				createIndices = append(createIndices, len(plan))
				plan = append(plan, createKey(allocated[1]))
				plan = append(plan, state(true, []meta{{low, active}, {high, active}})...)
				pageIndices := []int{len(plan)}
				plan = append(plan, page([]meta{{low, active}}, true))
				plan = append(plan, state(true, []meta{{low, active}, {high, active}})...)
				plan = append(plan, update(high, inactive))
				plan = append(plan, state(true, []meta{{low, active}, {high, inactive}})...)
				pageIndices = append(pageIndices, len(plan))
				plan = append(plan, page([]meta{{high, inactive}}, false))
				plan = append(plan, state(true, []meta{{low, active}, {high, inactive}})...)
				plan = append(plan, update(low, inactive))
				plan = append(plan, state(true, []meta{{low, inactive}, {high, inactive}})...)
				pageIndices = append(pageIndices, len(plan))
				plan = append(plan, page([]meta{{high, inactive}}, false))
				plan = append(plan, state(true, []meta{{low, inactive}, {high, inactive}})...)
				plan = append(plan, update(low, active))
				plan = append(plan, state(true, []meta{{low, active}, {high, inactive}})...)
				plan = append(plan, update(high, active))
				plan = append(plan, state(true, []meta{{low, active}, {high, active}})...)
				pageIndices = append(pageIndices, len(plan))
				plan = append(plan, page([]meta{{high, active}}, false))
				plan = append(plan, state(true, []meta{{low, active}, {high, active}})...)
				plan = append(plan, remove(high))
				plan = append(plan, state(true, []meta{{low, active}})...)
				pageIndices = append(pageIndices, len(plan))
				plan = append(plan, page(nil, false))
				plan = append(plan, state(true, []meta{{low, active}})...)
				createIndices = append(createIndices, len(plan))
				plan = append(plan, createKey(replacement))
				replacementState := []meta{{low, active}, {replacement, active}}
				if before {
					replacementState[0], replacementState[1] = replacementState[1], replacementState[0]
				}
				plan = append(plan, state(true, replacementState)...)
				var next []meta
				if !before {
					next = []meta{{replacement, active}}
				}
				pageIndices = append(pageIndices, len(plan))
				plan = append(plan, page(next, false))
				plan = append(plan, state(true, replacementState)...)
				plan = append(plan, remove(low))
				plan = append(plan, state(true, []meta{{replacement, active}})...)
				pageIndices = append(pageIndices, len(plan))
				plan = append(plan, page(next, false))
				plan = append(plan, state(true, []meta{{replacement, active}})...)
				plan = append(plan, remove(replacement))
				plan = append(plan, state(true, nil)...)
				pageIndices = append(pageIndices, len(plan))
				plan = append(plan, page(nil, false))
				plan = append(plan, state(true, nil)...)
				normalEnd := len(plan)
				cleanup := func(count int, unresolved bool) []step {
					var steps []step
					for _, k := range allocated[:count] {
						steps = append(steps, missing("DeleteAccessKey", url.Values{"UserName": {ownedName}, "AccessKeyId": {*k.AccessKeyId}}))
					}
					if unresolved {
						unknown := fullKey(ownedName, "UUUUUUUUUUUUUUUUUUUU", "u")
						steps = append(steps, keyList(ownedName, []meta{{unknown, active}}, "", "", false, ""), policyList(ownedName, nil), step{rootID, "DeleteUser", url.Values{"UserName": {ownedName}}, 409, syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", id)}, step{rootID, "GetUser", url.Values{"UserName": {ownedName}}, 200, response("iam", "GetUser", "<User>"+userXML(owned)+"</User>")}, userList(true))
					} else {
						steps = append(steps, keyList(ownedName, nil, "", "", false, ""), policyList(ownedName, nil), step{rootID, "DeleteUser", url.Values{"UserName": {ownedName}}, 200, response("iam", "DeleteUser", "")}, missing("GetUser", url.Values{"UserName": {ownedName}}))
						steps = append(steps, state(false, nil)...)
					}
					return steps
				}
				final := cleanup(3, false)
				plan = append(plan, final...)
				if normalEnd != 260 || len(plan) != 277 || len(pageIndices) != 8 || len(createIndices) != 3 {
					t.Fatalf("wrong independent key walk: normal=%d total=%d pages=%d creations=%d", normalEnd, len(plan), len(pageIndices), len(createIndices))
				}
				type scenario struct {
					name                           string
					at, status                     int
					body, header                   string
					lost, cancel, pass, unresolved bool
				}
				scenarios := []scenario{{name: "valid", at: -1, pass: true}, {name: "lost-committed-user-create", at: 13, lost: true}}
				for _, at := range createIndices {
					scenarios = append(scenarios, scenario{name: "lost-committed-key-create-" + strconv.Itoa(at), at: at, lost: true, unresolved: true})
				}
				for at, v := range plan {
					scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
					if at >= 13 {
						scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, cancel: true})
					}
					if v.status == 200 {
						scenarios = append(scenarios, scenario{name: "denied-" + strconv.Itoa(at), at: at, status: 403, body: syntheticError(queryNamespace("iam"), "Sender", "AccessDenied", id)})
					}
					if v.status == 404 {
						scenarios = append(scenarios, scenario{name: "accepted-decision-" + strconv.Itoa(at), at: at, status: 200, body: response("iam", v.action, ""), pass: at >= normalEnd && at < normalEnd+3}, scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: 404, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)}, scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 500, body: v.body}, scenario{name: "invalid-header-" + strconv.Itoa(at), at: at, status: 404, body: v.body, header: "invalid-header"}, scenario{name: "overlong-message-" + strconv.Itoa(at), at: at, status: 404, body: strings.Replace(v.body, "<Message>A &amp; B are invalid.</Message>", "<Message>"+strings.Repeat("x", 1025)+"</Message>", 1)})
					}
					if v.status != 200 {
						continue
					}
					var changes [][2]string
					switch v.action {
					case "GetUserPolicy":
						changes = [][2]string{{"<UserName>", "<UserName>changed-"}, {"<PolicyName>", "<PolicyName>changed-"}, {"<PolicyDocument>", "<PolicyDocument>changed-"}}
					case "ListUserPolicies":
						changes = [][2]string{{"<member>read</member>", ""}, {"<member>bootstrap-admin</member>", ""}, {"</PolicyNames>", "<member>unexpected</member></PolicyNames>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}}
					case "CreateUser", "GetUser", "ListUsers":
						for i, known := range append(append([]types.User(nil), users...), owned) {
							for field, change := range [][2]string{{"<UserName>", "<UserName>changed-"}, {"<UserId>", "<UserId>changed-"}, {"<Arn>", "<Arn>changed-"}, {"<Path>", "<Path>changed-"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"</UserId>", "</UserId><PasswordLastUsed>2026-10-05T00:00:00Z</PasswordLastUsed>"}} {
								if v.action == "CreateUser" && field == 1 {
									change = [2]string{"<UserId>owned-id</UserId>", "<UserId>probe-id</UserId>"}
								}
								if v.action == "CreateUser" && field == 4 {
									change[1] = "0001-01-01T00:00:00Z"
								}
								body := strings.Replace(v.body, userXML(known), strings.Replace(userXML(known), change[0], change[1], 1), 1)
								if body != v.body {
									scenarios = append(scenarios, scenario{name: "user-field-" + strconv.Itoa(at) + "-" + strconv.Itoa(i) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
								}
							}
						}
						if v.action == "ListUsers" {
							changes = [][2]string{{"<member>" + userXML(users[0]) + "</member>", ""}, {"</Users>", "<member>" + userXML(users[0]) + "</member></Users>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"}}
						}
					case "CreateAccessKey", "ListAccessKeys":
						changes = [][2]string{{"<UserName>", "<UserName>changed-"}, {"<AccessKeyId>", "<AccessKeyId>changed-"}, {"<Status>Active", "<Status>Broken"}, {"<Status>Inactive", "<Status>Active"}, {date.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {rootDate.Format(time.RFC3339), "2020-01-01T00:00:00Z"}, {"<SecretAccessKey>", "<SecretAccessKey>changed-"}, {"<AccessKeyMetadata>", "<AccessKeyMetadata><member><UserName>unexpected</UserName></member>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}}
						if v.action == "CreateAccessKey" {
							changes[4][1] = "0001-01-01T00:00:00Z"
							for _, alias := range append([]string{rootID, sourceID, rotationID}, lowID, highID) {
								if strings.Contains(v.body, "<AccessKeyId>"+alias+"</AccessKeyId>") {
									continue
								}
								if at == createIndices[0] && (alias == lowID || alias == highID) {
									continue
								}
								if at == createIndices[1] && alias == *allocated[1].AccessKeyId {
									continue
								}
								if at == createIndices[1] && alias != *allocated[0].AccessKeyId && (alias == lowID || alias == highID) {
									continue
								}
								keyID := *allocated[slices.Index(createIndices, at)].AccessKeyId
								scenarios = append(scenarios, scenario{name: "key-alias-" + strconv.Itoa(at) + "-" + alias, at: at, status: 200, body: strings.Replace(v.body, "<AccessKeyId>"+keyID+"</AccessKeyId>", "<AccessKeyId>"+alias+"</AccessKeyId>", 1)})
							}
						}
						if v.action == "ListAccessKeys" && strings.Contains(v.body, "<IsTruncated>false</IsTruncated>") {
							changes = append(changes, [2]string{"</IsTruncated>", "</IsTruncated><Marker>unexpected</Marker>"})
						}
					case "GetCallerIdentity":
						changes = [][2]string{{account, "999999999999"}, {"<UserId>", "<UserId>changed-"}, {"<Arn>", "<Arn>changed-"}}
					}
					for field, change := range changes {
						if at == 1 && change[0] == rootDate.Format(time.RFC3339) {
							change[1] = "0001-01-01T00:00:00Z"
						}
						body := strings.Replace(v.body, change[0], change[1], 1)
						if body != v.body {
							scenarios = append(scenarios, scenario{name: "field-" + strconv.Itoa(at) + "-" + strconv.Itoa(field), at: at, status: 200, body: body})
						}
					}
				}
				for _, at := range pageIndices {
					if at == pageIndices[0] {
						for field, change := range [][2]string{{"<Marker>after-low</Marker>", ""}, {"<Marker>after-low</Marker>", "<Marker></Marker>"}, {"<IsTruncated>true</IsTruncated>", "<IsTruncated>false</IsTruncated>"}} {
							scenarios = append(scenarios, scenario{name: "first-page-" + strconv.Itoa(field), at: at, status: 200, body: strings.Replace(plan[at].body, change[0], change[1], 1)})
						}
					}
					scenarios = append(scenarios, scenario{name: "wrong-page-member-" + strconv.Itoa(at), at: at, status: 200, body: strings.Replace(plan[at].body, "<AccessKeyMetadata>", "<AccessKeyMetadata><member>"+keyXML(keys[0], active)+"</member>", 1)})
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
									count := 0
									for _, at := range createIndices {
										if at < tc.at {
											count++
										}
									}
									finalStart = len(steps)
									steps = append(steps, cleanup(count, tc.unresolved)...)
								}
							} else if tc.at >= normalEnd+7 {
								steps = steps[:tc.at+1]
							}
						}
						type callerKey struct{}
						ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerKey{}, true))
						defer cancel()
						index := 0
						client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
							if index >= len(steps) {
								t.Fatal("unexpected or unbounded key mutation request")
							}
							at, expected := index, steps[index]
							index++
							if r.Context().Err() != nil {
								t.Fatal("cleanup reused canceled context")
							}
							if finalStart >= 0 && at >= finalStart {
								deadline, ok := r.Context().Deadline()
								if !ok || time.Until(deadline) > 20*time.Second || r.Context().Value(callerKey{}) != nil {
									t.Fatal("cleanup lacks fresh bounded background context")
								}
							} else if r.Context().Value(callerKey{}) != true {
								t.Fatal("normal request lost caller context")
							}
							data, err := io.ReadAll(r.Body)
							params, parseErr := url.ParseQuery(string(data))
							version, service, host := "2010-05-08", "iam", "127.0.0.1:1"
							if expected.action == "GetCallerIdentity" {
								version, service, host = "2011-06-15", "sts", "127.0.0.1:2"
							}
							want := url.Values{"Action": {expected.action}, "Version": {version}}
							for k, v := range expected.params {
								want[k] = v
							}
							if err != nil || parseErr != nil || !reflect.DeepEqual(params, want) || r.Method != "POST" || r.URL.Host != host || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+expected.signer+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != "" {
								t.Fatalf("request %d differs from independent key mutation oracle", at)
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
						bundle := Bundle{Account: account, Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
						bootstrap := aws.Credentials{AccessKeyID: rootID, SecretAccessKey: strings.Repeat("r", 40)}
						config := func(c aws.Credentials) aws.Config {
							return aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}
						}
						admin := iam.NewFromConfig(config(bootstrap), func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
						sourceConfig := config(aws.Credentials{AccessKeyID: sourceID, SecretAccessKey: *keys[0].SecretAccessKey})
						user := iam.NewFromConfig(sourceConfig, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
						sourceIdentity := sts.NewFromConfig(sourceConfig, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
						rotationIdentity := sts.NewFromConfig(config(aws.Credentials{AccessKeyID: rotationID, SecretAccessKey: *keys[1].SecretAccessKey}), func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
						passed := checkKeyMutationWalk(ctx, admin, user, sourceIdentity, rotationIdentity, bootstrap, bundle, users, keys, original)
						if passed != tc.pass || index != len(steps) {
							t.Fatal("wrong key mutation result, request bound or independent cleanup")
						}
					})
				}
			})
		}
	}
}

func TestKeyMutationWalkPreflightGuards(t *testing.T) {
	for _, mode := range []string{"missing-admin", "missing-user-client", "missing-source-identity", "missing-rotation-identity", "missing-account", "missing-user", "empty-user-name", "duplicate-users", "case-fold-users", "missing-user-id", "missing-user-date", "foreign-user", "unsupported-user", "missing-key", "nil-key", "inactive-key", "wrong-key-user", "missing-key-date", "missing-key-secret", "key-is-bootstrap", "duplicate-keys", "short-bootstrap-id", "short-bootstrap-secret", "bootstrap-token", "missing-policy", "wrong-policy-name", "invalid-json", "nonobject-policy", "invalid-utf8", "long-owned-name", "invalid-owned-name", "owned-name-is-bootstrap"} {
		t.Run(mode, func(t *testing.T) {
			date := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			knownUser := func(name, uid string) types.User {
				return types.User{UserName: aws.String(name), UserId: aws.String(uid), Arn: aws.String("arn:aws:iam::123456789012:user/" + name), Path: aws.String("/"), CreateDate: &date}
			}
			users := []types.User{knownUser("bootstrap", "root-id"), knownUser("probe-user", "probe-id")}
			knownKey := func(id string) *types.AccessKey {
				return &types.AccessKey{UserName: users[1].UserName, AccessKeyId: aws.String(id), SecretAccessKey: aws.String(strings.Repeat("s", 40)), Status: types.StatusTypeActive, CreateDate: &date}
			}
			keys := []*types.AccessKey{knownKey(strings.Repeat("B", 20)), knownKey(strings.Repeat("C", 20))}
			original := []knownPolicy{{"read", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}}`}}
			bootstrap := aws.Credentials{AccessKeyID: strings.Repeat("R", 20), SecretAccessKey: strings.Repeat("r", 40)}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
			client := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid key mutation preflight reached transport")
				return nil, context.Canceled
			})}
			config := aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return bootstrap, nil })}
			admin := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			user := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
			sourceIdentity := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			rotationIdentity := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String(bundle.STSEndpoint) })
			switch mode {
			case "missing-admin":
				admin = nil
			case "missing-user-client":
				user = nil
			case "missing-source-identity":
				sourceIdentity = nil
			case "missing-rotation-identity":
				rotationIdentity = nil
			case "missing-account":
				bundle.Account = ""
			case "missing-user":
				users = users[:1]
			case "empty-user-name":
				users[1].UserName = nil
			case "duplicate-users":
				users[0] = users[1]
			case "case-fold-users":
				users[0] = knownUser("PROBE-USER", "root-id")
			case "missing-user-id":
				users[1].UserId = nil
			case "missing-user-date":
				users[0].CreateDate = nil
			case "foreign-user":
				users[0].Arn = aws.String("arn:aws:iam::999999999999:user/bootstrap")
			case "unsupported-user":
				users[1].PasswordLastUsed = &date
			case "missing-key":
				keys = keys[:1]
			case "nil-key":
				keys[0] = nil
			case "inactive-key":
				keys[1].Status = types.StatusTypeInactive
			case "wrong-key-user":
				keys[0].UserName = users[0].UserName
			case "missing-key-date":
				keys[1].CreateDate = nil
			case "missing-key-secret":
				keys[0].SecretAccessKey = nil
			case "key-is-bootstrap":
				keys[0].AccessKeyId = aws.String(bootstrap.AccessKeyID)
			case "duplicate-keys":
				keys[1] = keys[0]
			case "short-bootstrap-id":
				bootstrap.AccessKeyID = "short"
			case "short-bootstrap-secret":
				bootstrap.SecretAccessKey = "short"
			case "bootstrap-token":
				bootstrap.SessionToken = "unexpected"
			case "missing-policy":
				original = nil
			case "wrong-policy-name":
				original[0].name = "other"
			case "invalid-json":
				original[0].text = "{bad}"
			case "nonobject-policy":
				original[0].text = "null"
			case "invalid-utf8":
				original[0].text = "{\xff}"
			case "long-owned-name":
				users[1] = knownUser(strings.Repeat("x", 64), "probe-id")
				keys[0].UserName = users[1].UserName
				keys[1].UserName = users[1].UserName
			case "invalid-owned-name":
				users[1] = knownUser("bad/name", "probe-id")
				keys[0].UserName = users[1].UserName
				keys[1].UserName = users[1].UserName
			case "owned-name-is-bootstrap":
				users[0] = knownUser("PROBE-USER-KEYPAGES", "root-id")
			}
			if checkKeyMutationWalk(context.Background(), admin, user, sourceIdentity, rotationIdentity, bootstrap, bundle, users, keys, original) {
				t.Fatal("invalid key mutation preflight passed")
			}
		})
	}
}
