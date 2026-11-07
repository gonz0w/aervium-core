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

func TestRequiredUserKeyInputsWireAndPreservation(t *testing.T) {
	testUserKeyRejectionFixtures(t, "required")
}

func TestOptionalUserKeyTargetsWireAndPreservation(t *testing.T) {
	testUserKeyRejectionFixtures(t, "optional")
}

func TestAccessKeyInputBoundsWireAndPreservation(t *testing.T) {
	testUserKeyRejectionFixtures(t, "bounds")
}

func TestExistingUserNameBoundsWireAndPreservation(t *testing.T) {
	testUserKeyRejectionFixtures(t, "user-name")
}

func TestUserPolicyNameRejectionsWireAndPreservation(t *testing.T) {
	testUserKeyRejectionFixtures(t, "policy-names")
}

func TestUserPolicyDocumentRejectionsWireAndPreservation(t *testing.T) {
	testUserKeyRejectionFixtures(t, "policy-documents")
}

func testUserKeyRejectionFixtures(t *testing.T, mode string) {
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
	plan := append([]step{state[6], state[2]}, state...)
	// Independent required field oracles; Create's valid Path must survive omission.
	inputs := []struct {
		action, field string
		remaining     url.Values
	}{
		{"CreateUser", "UserName", url.Values{"Path": {"/"}}},
		{"DeleteUser", "UserName", url.Values{}},
		{"UpdateAccessKey", "AccessKeyId", url.Values{"UserName": {name}, "Status": {"Inactive"}}},
		{"UpdateAccessKey", "Status", url.Values{"UserName": {name}, "AccessKeyId": {firstKey}}},
		{"DeleteAccessKey", "AccessKeyId", url.Values{"UserName": {name}}},
	}
	validation := syntheticError(queryNamespace("iam"), "Sender", "ValidationError", id)
	var negatives []step
	if mode == "optional" {
		for _, action := range []string{"GetUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey"} {
			for _, signer := range []string{rootKey, firstKey} {
				for _, missing := range []bool{false, true} {
					target, code, status := "", "ValidationError", 400
					if missing {
						target, code, status = name+"-missing", "NoSuchEntity", 404
						if signer == firstKey {
							code, status = "AccessDenied", 403
						}
					}
					params := url.Values{"UserName": {target}}
					if action == "UpdateAccessKey" || action == "DeleteAccessKey" {
						params.Set("AccessKeyId", firstKey)
					}
					if action == "UpdateAccessKey" {
						params.Set("Status", "Inactive")
					}
					negatives = append(negatives, step{signer, action, params, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
				}
			}
		}
	} else if mode == "bounds" {
		// Exact independently enumerated values, statuses and errors. The final
		// two-byte character tests ASCII grammar at an otherwise valid byte length.
		ids := []struct {
			value, code string
			status      int
		}{
			{"AAAAAAAAAAAAAAA", "ValidationError", 400},
			{"AAAAAAAAAAAAAAA_", "NoSuchEntity", 404},
			{strings.Repeat("A0_", 42) + "A0", "NoSuchEntity", 404},
			{strings.Repeat("A", 129), "ValidationError", 400},
			{"AAAAAAAAAAAAAAA!", "ValidationError", 400},
			{"AAAAAAAAAAAAAAé", "ValidationError", 400},
		}
		for _, action := range []string{"UpdateAccessKey", "DeleteAccessKey"} {
			for _, v := range ids {
				params := url.Values{"UserName": {name}, "AccessKeyId": {v.value}}
				if action == "UpdateAccessKey" {
					params.Set("Status", "Inactive")
				}
				negatives = append(negatives, step{rootKey, action, params, v.status, syntheticError(queryNamespace("iam"), "Sender", v.code, id)})
			}
		}
		for _, invalid := range []string{"active", "inactive", "Active ", "Broken"} {
			negatives = append(negatives, step{rootKey, "UpdateAccessKey", url.Values{"UserName": {name}, "AccessKeyId": {firstKey}, "Status": {invalid}}, 400, validation})
		}
	} else if mode == "policy-names" {
		for _, action := range []string{"PutUserPolicy", "GetUserPolicy", "DeleteUserPolicy"} {
			for _, policy := range []string{"_", strings.Repeat("zz", 59) + "_+=,.@-A09", strings.Repeat("zzz", 43), "", "bad name", "!", "é"} {
				valid := policy == "_" || len(policy) == 128
				for _, signer := range []string{rootKey, firstKey} {
					if valid && action == "PutUserPolicy" && signer == rootKey {
						continue
					}
					params := url.Values{"UserName": {name}, "PolicyName": {policy}}
					if action == "PutUserPolicy" {
						params.Set("PolicyDocument", read)
					}
					code, status := "ValidationError", 400
					if valid {
						code, status = "NoSuchEntity", 404
						if signer == firstKey {
							code, status = "AccessDenied", 403
						}
					}
					negatives = append(negatives, step{signer, action, params, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
				}
			}
		}
	} else if mode == "policy-documents" {
		// Independently written raw document inventory, including valid JSON
		// with non-Latin-1 metadata and exactly 131073 ASCII characters.
		for _, text := range []string{"0", "\v" + read, "\x1f" + read, "\x00" + read,
			`{"Id":"Ā",` + read[1:], `{"Id":"😀",` + read[1:], strings.Repeat(" ", 131073-len(read)) + read} {
			for _, policy := range []string{"read", "document-input"} {
				for _, signer := range []string{rootKey, firstKey} {
					code, status := "MalformedPolicyDocument", 400
					if signer == firstKey {
						code, status = "AccessDenied", 403
					}
					negatives = append(negatives, step{signer, "PutUserPolicy", url.Values{"UserName": {name}, "PolicyName": {policy}, "PolicyDocument": {text}}, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
				}
			}
		}
	} else if mode == "user-name" {
		// Independent wire inventory: valid absent 65/128-character names,
		// over-limit 129-character names, then CreateUser's separate limit.
		for _, action := range []string{"GetUser", "DeleteUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "GetUserPolicy", "ListUserPolicies", "DeleteUserPolicy"} {
			for _, target := range []string{strings.Repeat("zzzzz", 13), strings.Repeat("zz", 59) + "_+=,.@-A09", strings.Repeat("zzz", 43)} {
				for _, signer := range []string{rootKey, firstKey} {
					if len(target) == 129 && signer == firstKey {
						continue
					}
					params := url.Values{"UserName": {target}}
					if action == "UpdateAccessKey" || action == "DeleteAccessKey" {
						params.Set("AccessKeyId", firstKey)
					}
					if action == "UpdateAccessKey" {
						params.Set("Status", "Inactive")
					}
					if action == "PutUserPolicy" || action == "GetUserPolicy" || action == "DeleteUserPolicy" {
						params.Set("PolicyName", "read")
					}
					if action == "PutUserPolicy" {
						params.Set("PolicyDocument", read)
					}
					code, status := "NoSuchEntity", 404
					if signer == firstKey {
						code, status = "AccessDenied", 403
					}
					if len(target) == 129 {
						code, status = "ValidationError", 400
					}
					negatives = append(negatives, step{signer, action, params, status, syntheticError(queryNamespace("iam"), "Sender", code, id)})
				}
			}
		}
		for _, target := range []string{strings.Repeat("zzzzz", 13), strings.Repeat("zz", 64), strings.Repeat("zzz", 43)} {
			negatives = append(negatives, step{rootKey, "CreateUser", url.Values{"UserName": {target}}, 400, validation})
		}
	} else {
		for _, v := range inputs {
			for _, empty := range []bool{false, true} {
				params := url.Values{}
				for key, values := range v.remaining {
					params[key] = append([]string(nil), values...)
				}
				if empty {
					params.Set(v.field, "")
				}
				negatives = append(negatives, step{rootKey, v.action, params, 400, validation})
			}
		}
	}
	for _, negative := range negatives {
		plan = append(plan, negative)
		plan = append(plan, state...)
	}
	finalStart := len(plan)
	plan = append(plan, state...)
	bound := 132
	if mode == "optional" {
		bound = 242
	} else if mode == "bounds" {
		bound = 198
	} else if mode == "user-name" {
		bound = 605
	} else if mode == "policy-names" {
		bound = 462
	} else if mode == "policy-documents" {
		bound = 330
	}
	if len(plan) != bound {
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
		{name: "snapshot-wrong-user", at: 0, status: 200, body: strings.Replace(state[6].body, "<UserName>bootstrap</UserName>", "<UserName>foreign</UserName>", 1)},
		{name: "snapshot-wrong-policy", at: 0, status: 200, body: strings.Replace(state[6].body, "<PolicyName>bootstrap-admin</PolicyName>", "<PolicyName>foreign</PolicyName>", 1)},
		{name: "snapshot-invalid-json", at: 0, status: 200, body: strings.Replace(state[6].body, url.QueryEscape(bootstrapText), "not-json", 1)},
		{name: "snapshot-wrong-key-id", at: 1, status: 200, body: strings.Replace(state[2].body, rootKey, firstKey, 1)},
		{name: "snapshot-wrong-key-user", at: 1, status: 200, body: strings.Replace(state[2].body, "<UserName>bootstrap", "<UserName>foreign", 1)},
		{name: "snapshot-key-inactive", at: 1, status: 200, body: strings.Replace(state[2].body, "<Status>Active", "<Status>Inactive", 1)},
		{name: "snapshot-key-truncated", at: 1, status: 200, body: strings.Replace(state[2].body, "<IsTruncated>false", "<IsTruncated>true", 1)},
		{name: "snapshot-key-marker", at: 1, status: 200, body: strings.Replace(state[2].body, "</ListAccessKeysResult>", "<Marker>unexpected</Marker></ListAccessKeysResult>", 1)},
		{name: "snapshot-key-date-non-utc", at: 1, status: 200, body: strings.Replace(state[2].body, rootDate.Format(time.RFC3339), rootDate.In(time.FixedZone("synthetic", 3600)).Format(time.RFC3339), 1)},
		{name: "wrong-code", at: 12, status: 400, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
		{name: "wrong-status", at: 12, status: 409, body: negatives[0].body},
		{name: "wrong-namespace", at: 12, status: 400, body: strings.Replace(negatives[0].body, queryNamespace("iam"), queryNamespace("sts"), 1)},
		{name: "uncorrelated-id", at: 12, status: 400, body: negatives[0].body, header: "fedcba9876543210fedcba9876543210"},
		{name: "missing-message", at: 12, status: 400, body: strings.Replace(negatives[0].body, "<Message>A &amp; B are invalid.</Message>", "", 1)},
		{name: "lost-first-response", at: 12, lost: true},
		{name: "lost-middle-response", at: 56, lost: true},
		{name: "lost-late-response", at: 100, lost: true},
		{name: "canceled-key-read", at: 58, lost: true, cancel: true},
		{name: "canceled-second-key-identity", at: 22, lost: true, cancel: true},
	}
	corrupt := []string{
		strings.Replace(state[0].body, "id-user", "changed-id", 1),
		strings.Replace(state[1].body, "<Status>Active", "<Status>Inactive", 1),
		strings.Replace(state[2].body, rootDate.Format(time.RFC3339), date.Format(time.RFC3339), 1),
		strings.Replace(state[3].body, "<member>read</member>", "<member>extra</member>", 1),
		strings.Replace(state[4].body, url.QueryEscape(read), url.QueryEscape(read+"\n"), 1),
		strings.Replace(state[5].body, "<member>bootstrap-admin</member>", "<member>foreign</member>", 1),
		strings.Replace(state[6].body, url.QueryEscape(bootstrapText), url.QueryEscape(bootstrapText+"\n"), 1),
		strings.Replace(state[7].body, "id-user", "changed-id", 1),
		strings.Replace(state[8].body, account, "999999999999", 1),
		strings.Replace(state[9].body, "id-user", "foreign-id", 1),
	}
	for i, body := range corrupt {
		scenarios = append(scenarios, scenario{name: "baseline-property-" + strconv.Itoa(i), at: 2 + i, status: 200, body: body}, scenario{name: "final-property-" + strconv.Itoa(i), at: finalStart + i, status: 200, body: body})
	}
	for negative := 0; negative < len(negatives); negative++ {
		at := 12 + negative*11
		scenarios = append(scenarios, scenario{name: "accepted-input-" + strconv.Itoa(negative), at: at, status: 200, body: validation})
		for i, body := range corrupt {
			scenarios = append(scenarios, scenario{name: "preservation-" + strconv.Itoa(negative) + "-" + strconv.Itoa(i), at: at + 1 + i, status: 200, body: body})
		}
	}
	if mode != "required" {
		for i, negative := range negatives {
			at := 12 + i*11
			scenarios = append(scenarios,
				scenario{name: "lost-request-" + strconv.Itoa(i), at: at, lost: true},
				scenario{name: "canceled-request-" + strconv.Itoa(i), at: at, lost: true, cancel: true},
				scenario{name: "wrong-request-code-" + strconv.Itoa(i), at: at, status: negative.status, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", id)},
				scenario{name: "wrong-request-status-" + strconv.Itoa(i), at: at, status: 409, body: negative.body},
				scenario{name: "wrong-request-namespace-" + strconv.Itoa(i), at: at, status: negative.status, body: strings.Replace(negative.body, queryNamespace("iam"), queryNamespace("sts"), 1)},
				scenario{name: "wrong-request-id-" + strconv.Itoa(i), at: at, status: negative.status, body: negative.body, header: "fedcba9876543210fedcba9876543210"})
		}
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			steps := append([]step(nil), plan...)
			cleanupStart := finalStart
			if tc.at >= 0 {
				steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
				steps = steps[:tc.at+1]
				if tc.at < finalStart {
					cleanupStart = -1
				}
				if tc.at >= 12 && tc.at < finalStart {
					cleanupStart = len(steps)
					steps = append(steps, state...)
				}
			}
			type callerContextKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerContextKey{}, true))
			defer cancel()
			index := 0
			client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
				if index >= len(steps) {
					t.Fatal("unexpected/unbounded user-key rejection request")
				}
				at := index
				expected := steps[index]
				index++
				if r.Context().Err() != nil {
					t.Fatal("final verification reused canceled caller context")
				}
				if cleanupStart >= 0 && at >= cleanupStart {
					deadline, ok := r.Context().Deadline()
					if !ok || time.Until(deadline) > 20*time.Second || r.Context().Value(callerContextKey{}) != nil {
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
			check := checkRequiredUserKeyInputs
			if mode == "optional" {
				check = checkOptionalUserKeyTargets
			} else if mode == "bounds" {
				check = checkAccessKeyInputBounds
			} else if mode == "user-name" {
				check = checkExistingUserNameBounds
			} else if mode == "policy-names" {
				check = checkUserPolicyNameRejections
			} else if mode == "policy-documents" {
				check = checkUserPolicyDocumentRejections
			}
			passed := check(ctx, sdk(rootKey), sdk(firstKey), client, bootstrap, bundle, users, keys, read)
			if passed != tc.pass || index != len(steps) {
				t.Fatal("wrong user-key rejection result, verification bound or finalization")
			}
		})
	}
}
