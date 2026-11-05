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

// This literal public-wire oracle imports no Core code. Distinct host/signers
// and opaque markers make cross-fixture request routing observable even when
// both accounts, target names and ARNs are equal.
func TestForeignCursorIsolationSDKSequence(t *testing.T) {
	const requestID = "0123456789abcdef0123456789abcdef"
	const temporary = "z-foreign-cursor"
	const userDeny = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*"}}`
	const roleDeny = `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*"}}`
	date := time.Date(2026, 10, 6, 0, 0, 0, 0, time.UTC)
	for _, sameAccount := range []bool{false, true} {
		for _, extraFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("same-account-%t-extra-first-%t", sameAccount, extraFirst), func(t *testing.T) {
				var seeds [2]isolationSeed
				var extras [2]types.AccessKey
				var roots [2]aws.Credentials
				var markers [2][3]string
				for i := range seeds {
					account := fmt.Sprintf("%012d", i+1)
					if sameAccount {
						account = "000000000001"
					}
					uid, rid := fmt.Sprintf("user-%d", i), fmt.Sprintf("role-%d", i)
					userARN, roleARN := "arn:aws:iam::"+account+":user/isolation-user", "arn:aws:iam::"+account+":role/isolation-role"
					// Policy/trust expectations are literal, independent of helper constructors.
					trust := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + userARN + `"}}}`
					readUser := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetUser","Resource":"` + userARN + `"}}`
					readRole := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"` + roleARN + `"}}`
					originalID, extraID := strings.Repeat(string(rune('C'+i)), 20), strings.Repeat(string(rune('X'+i)), 20)
					if extraFirst {
						originalID, extraID = extraID, originalID
					}
					key := &types.AccessKey{UserName: aws.String("isolation-user"), AccessKeyId: aws.String(originalID), SecretAccessKey: aws.String(strings.Repeat(string(rune('c'+i)), 40)), Status: types.StatusTypeActive, CreateDate: &date}
					extras[i] = *key
					extras[i].AccessKeyId, extras[i].SecretAccessKey = aws.String(extraID), aws.String(strings.Repeat(string(rune('x'+i)), 40))
					roots[i] = aws.Credentials{AccessKeyID: strings.Repeat(string(rune('A'+i)), 20), SecretAccessKey: strings.Repeat(string(rune('a'+i)), 40)}
					seeds[i] = isolationSeed{
						fixture: Fixture{bundle: Bundle{Account: account, Region: "us-east-1", IAMEndpoint: fmt.Sprintf("https://127.0.0.1:%d/", 1+2*i), STSEndpoint: fmt.Sprintf("https://127.0.0.1:%d/", 2+2*i)}},
						userID:  uid, userARN: userARN, roleID: rid, roleARN: roleARN,
						user:      aws.Credentials{AccessKeyID: originalID, SecretAccessKey: *key.SecretAccessKey},
						session:   aws.Credentials{AccessKeyID: strings.Repeat(string(rune('S'+i)), 20), SecretAccessKey: strings.Repeat(string(rune('s'+i)), 40), SessionToken: strings.Repeat(string(rune('t'+i)), 48)},
						knownKey:  key,
						knownUser: &types.User{UserName: aws.String("isolation-user"), Path: aws.String("/"), UserId: aws.String(uid), Arn: aws.String(userARN), CreateDate: &date},
						knownRole: &types.Role{RoleName: aws.String("isolation-role"), Path: aws.String("/"), RoleId: aws.String(rid), Arn: aws.String(roleARN), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(trust)), MaxSessionDuration: aws.Int32(3600)},
						state:     isolationState{userIDs: []string{"root-" + strconv.Itoa(i) + ":arn:aws:iam::" + account + ":user/bootstrap", uid + ":" + userARN}, roleIDs: []string{"peer-" + strconv.Itoa(i) + ":arn:aws:iam::" + account + ":role/isolation-other", rid + ":" + roleARN}, keys: []string{originalID + ":Active"}, userPolicy: url.QueryEscape(readUser), rolePolicy: url.QueryEscape(readRole), trust: url.QueryEscape(trust)},
					}
					for family := range markers[i] {
						markers[i][family] = fmt.Sprintf("opaque-%d-%d", i, family)
					}
				}
				type step struct {
					side   int
					action string
					params url.Values
					signer aws.Credentials
					status int
					body   string
					// Failure in a six-call snapshot still executes its remaining calls.
					failureEnd int
				}
				response := func(service, action, body string) string {
					return "<" + action + "Response xmlns=\"" + queryNamespace(service) + "\"><" + action + "Result>" + body + "</" + action + "Result><ResponseMetadata><RequestId>" + requestID + "</RequestId></ResponseMetadata></" + action + "Response>"
				}
				userXML := func(u *types.User) string {
					return "<UserName>" + *u.UserName + "</UserName><Path>" + *u.Path + "</Path><UserId>" + *u.UserId + "</UserId><Arn>" + *u.Arn + "</Arn><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
				}
				roleXML := func(r *types.Role) string {
					return "<RoleName>" + *r.RoleName + "</RoleName><Path>" + *r.Path + "</Path><RoleId>" + *r.RoleId + "</RoleId><Arn>" + *r.Arn + "</Arn><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate><AssumeRolePolicyDocument>" + *r.AssumeRolePolicyDocument + "</AssumeRolePolicyDocument><MaxSessionDuration>3600</MaxSessionDuration>"
				}
				keyXML := func(k *types.AccessKey) string {
					return "<UserName>isolation-user</UserName><AccessKeyId>" + *k.AccessKeyId + "</AccessKeyId><Status>Active</Status><CreateDate>" + date.Format(time.RFC3339) + "</CreateDate>"
				}
				keyPage := func(keys []*types.AccessKey, more bool, next string) string {
					body := "<AccessKeyMetadata>"
					for _, k := range keys {
						body += "<member>" + keyXML(k) + "</member>"
					}
					body += "</AccessKeyMetadata><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
					if next != "" {
						body += "<Marker>" + next + "</Marker>"
					}
					return body
				}
				policyPage := func(names []string, more bool, next string) string {
					body := "<PolicyNames>"
					for _, n := range names {
						body += "<member>" + n + "</member>"
					}
					body += "</PolicyNames><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
					if next != "" {
						body += "<Marker>" + next + "</Marker>"
					}
					return body
				}
				ok := func(i int, action string, params url.Values, body string) step {
					return step{side: i, action: action, params: params, signer: roots[i], status: 200, body: response("iam", action, body)}
				}
				absent := func(i int, action, target string) step {
					s := ok(i, action, url.Values{target: {"isolation-" + strings.ToLower(strings.TrimSuffix(target, "Name"))}, "PolicyName": {temporary}}, "")
					s.status, s.body = 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", requestID)
					return s
				}
				getPolicy := func(i int, role bool, name, text string) step {
					action, target, value := "GetUserPolicy", "UserName", "isolation-user"
					if role {
						action, target, value = "GetRolePolicy", "RoleName", "isolation-role"
					}
					return ok(i, action, url.Values{target: {value}, "PolicyName": {name}}, "<"+target+">"+value+"</"+target+"><PolicyName>"+name+"</PolicyName><PolicyDocument>"+text+"</PolicyDocument>")
				}
				state := func(i int, active bool) []step {
					s := seeds[i]
					keys := []*types.AccessKey{s.knownKey}
					names := []string{"read"}
					if active {
						keys = append(keys, &extras[i])
						names = append(names, temporary)
					}
					slices.SortFunc(keys, func(a, b *types.AccessKey) int { return strings.Compare(*a.AccessKeyId, *b.AccessKeyId) })
					users := "<Users><member><UserId>root-" + strconv.Itoa(i) + "</UserId><Arn>arn:aws:iam::" + s.fixture.bundle.Account + ":user/bootstrap</Arn></member><member>" + userXML(s.knownUser) + "</member></Users><IsTruncated>false</IsTruncated>"
					roles := "<Roles><member><RoleId>peer-" + strconv.Itoa(i) + "</RoleId><Arn>arn:aws:iam::" + s.fixture.bundle.Account + ":role/isolation-other</Arn></member><member>" + roleXML(s.knownRole) + "</member></Roles><IsTruncated>false</IsTruncated>"
					listKeys := ok(i, "ListAccessKeys", url.Values{"UserName": {"isolation-user"}}, keyPage(keys, false, ""))
					readUser, readRole := getPolicy(i, false, "read", s.state.userPolicy), getPolicy(i, true, "read", s.state.rolePolicy)
					getRole := ok(i, "GetRole", url.Values{"RoleName": {"isolation-role"}}, "<Role>"+roleXML(s.knownRole)+"</Role>")
					p := []step{ok(i, "ListUsers", nil, users), ok(i, "ListRoles", nil, roles), listKeys, readUser, readRole, getRole,
						ok(i, "GetUser", url.Values{"UserName": {"isolation-user"}}, "<User>"+userXML(s.knownUser)+"</User>"), getRole, listKeys,
						ok(i, "ListUserPolicies", url.Values{"UserName": {"isolation-user"}}, policyPage(names, false, "")), readUser}
					if active {
						p = append(p, getPolicy(i, false, temporary, url.QueryEscape(userDeny)))
					}
					p = append(p, ok(i, "ListRolePolicies", url.Values{"RoleName": {"isolation-role"}}, policyPage(names, false, "")), readRole)
					if active {
						p = append(p, getPolicy(i, true, temporary, url.QueryEscape(roleDeny)))
					}
					for j, c := range []aws.Credentials{s.user, s.session} {
						id, arn := s.userID, s.userARN
						if j == 1 {
							id, arn = s.roleID+":isolation-session", "arn:aws:sts::"+s.fixture.bundle.Account+":assumed-role/isolation-role/isolation-session"
						}
						p = append(p, step{side: i, action: "GetCallerIdentity", signer: c, status: 200, body: response("sts", "GetCallerIdentity", "<Account>"+s.fixture.bundle.Account+"</Account><UserId>"+id+"</UserId><Arn>"+arn+"</Arn>")})
					}
					return p
				}
				var plan []step
				appendState := func(i int, active bool) {
					start := len(plan)
					plan = append(plan, state(i, active)...)
					for at := start; at < start+6; at++ {
						plan[at].failureEnd = start + 6
					}
				}
				for i := range seeds {
					appendState(i, false)
					plan = append(plan, absent(i, "GetUserPolicy", "UserName"), absent(i, "GetRolePolicy", "RoleName"))
				}
				if len(plan) != 34 {
					t.Fatal("baseline oracle count changed")
				}
				var creates [2]int
				for i := range seeds {
					creates[i] = len(plan)
					plan = append(plan, ok(i, "CreateAccessKey", url.Values{"UserName": {"isolation-user"}}, "<AccessKey>"+keyXML(&extras[i])+"<SecretAccessKey>"+*extras[i].SecretAccessKey+"</SecretAccessKey></AccessKey>"),
						ok(i, "PutUserPolicy", url.Values{"UserName": {"isolation-user"}, "PolicyName": {temporary}, "PolicyDocument": {userDeny}}, ""),
						ok(i, "PutRolePolicy", url.Values{"RoleName": {"isolation-role"}, "PolicyName": {temporary}, "PolicyDocument": {roleDeny}}, ""))
					appendState(i, true)
					first := seeds[i].knownKey
					if extraFirst {
						first = &extras[i]
					}
					plan = append(plan, ok(i, "ListAccessKeys", url.Values{"UserName": {"isolation-user"}, "MaxItems": {"1"}}, keyPage([]*types.AccessKey{first}, true, markers[i][0])),
						ok(i, "ListUserPolicies", url.Values{"UserName": {"isolation-user"}, "MaxItems": {"1"}}, policyPage([]string{"read"}, true, markers[i][1])),
						ok(i, "ListRolePolicies", url.Values{"RoleName": {"isolation-role"}, "MaxItems": {"1"}}, policyPage([]string{"read"}, true, markers[i][2])))
				}
				for i := range seeds {
					for family, action := range []string{"ListAccessKeys", "ListUserPolicies", "ListRolePolicies"} {
						target, value := "UserName", "isolation-user"
						if family == 2 {
							target, value = "RoleName", "isolation-role"
						}
						foreign := ok(i, action, url.Values{target: {value}, "MaxItems": {"1"}, "Marker": {markers[1-i][family]}}, "")
						foreign.status, foreign.body = 400, syntheticError(queryNamespace("iam"), "Sender", "ValidationError", requestID)
						plan = append(plan, foreign)
						appendState(i, true)
						appendState(1-i, true)
					}
					last := &extras[i]
					if extraFirst {
						last = seeds[i].knownKey
					}
					plan = append(plan, ok(i, "ListAccessKeys", url.Values{"UserName": {"isolation-user"}, "MaxItems": {"1"}, "Marker": {markers[i][0]}}, keyPage([]*types.AccessKey{last}, false, "")),
						ok(i, "ListUserPolicies", url.Values{"UserName": {"isolation-user"}, "MaxItems": {"1"}, "Marker": {markers[i][1]}}, policyPage([]string{temporary}, false, "")),
						ok(i, "ListRolePolicies", url.Values{"RoleName": {"isolation-role"}, "MaxItems": {"1"}, "Marker": {markers[i][2]}}, policyPage([]string{temporary}, false, "")))
					appendState(i, true)
				}
				normalEnd := len(plan)
				cleanup := func(owned [2]bool, unresolved int) []step {
					var p []step
					for i := range seeds {
						if owned[i] {
							p = append(p, ok(i, "DeleteAccessKey", url.Values{"UserName": {"isolation-user"}, "AccessKeyId": {*extras[i].AccessKeyId}}, ""))
						}
						p = append(p, ok(i, "DeleteUserPolicy", url.Values{"UserName": {"isolation-user"}, "PolicyName": {temporary}}, ""), absent(i, "GetUserPolicy", "UserName"), ok(i, "DeleteRolePolicy", url.Values{"RoleName": {"isolation-role"}, "PolicyName": {temporary}}, ""), absent(i, "GetRolePolicy", "RoleName"))
						start := len(p)
						baseline := state(i, false)
						if unresolved == i {
							// An allocation committed without a usable response is never adopted.
							// Public restoration sees the residue and fails; the peer still cleans up.
							baseline = baseline[:6]
							baseline[2].body = response("iam", "ListAccessKeys", keyPage([]*types.AccessKey{seeds[i].knownKey, &extras[i]}, false, ""))
						}
						p = append(p, baseline...)
						for at := start; at < start+6; at++ {
							p[at].failureEnd = start + 6
						}
					}
					return p
				}
				final := cleanup([2]bool{true, true}, -1)
				for at := range final {
					if final[at].failureEnd != 0 {
						final[at].failureEnd += normalEnd
					}
				}
				plan = append(plan, final...)
				if normalEnd != 330 || len(plan) != 370 {
					t.Fatal("independent foreign-cursor oracle count changed")
				}
				type scenario struct {
					name                             string
					at, status                       int
					body, header                     string
					lost, canceled, pass, unresolved bool
				}
				scenarios := []scenario{{name: "valid", at: -1, pass: true}}
				// Four successful account/order combinations, one complete fault sweep.
				if !sameAccount && !extraFirst {
					for at, v := range plan {
						scenarios = append(scenarios, scenario{name: "lost-" + strconv.Itoa(at), at: at, lost: true})
						if at >= 34 && at < normalEnd {
							scenarios = append(scenarios, scenario{name: "canceled-" + strconv.Itoa(at), at: at, lost: true, canceled: true})
						}
						if v.status != 200 {
							scenarios = append(scenarios, scenario{name: "accepted-rejection-" + strconv.Itoa(at), at: at, status: 200, body: response("iam", v.action, "")}, scenario{name: "wrong-code-" + strconv.Itoa(at), at: at, status: v.status, body: syntheticError(queryNamespace("iam"), "Sender", "InvalidAction", requestID)}, scenario{name: "wrong-status-" + strconv.Itoa(at), at: at, status: 500, body: v.body}, scenario{name: "wrong-header-" + strconv.Itoa(at), at: at, status: v.status, body: v.body, header: "bad-header"})
						}
					}
					for _, at := range creates {
						scenarios = append(scenarios, scenario{name: "lost-committed-key-" + strconv.Itoa(at), at: at, lost: true, unresolved: true}, scenario{name: "malformed-committed-key-" + strconv.Itoa(at), at: at, status: 200, body: strings.Replace(plan[at].body, "<SecretAccessKey>", "<SecretAccessKey>wrong", 1), unresolved: true})
						for i, s := range seeds {
							for _, alias := range []string{roots[i].AccessKeyID, s.user.AccessKeyID, s.session.AccessKeyID} {
								scenarios = append(scenarios, scenario{name: fmt.Sprintf("key-alias-%d-%s", at, alias), at: at, status: 200, body: strings.Replace(plan[at].body, *extras[plan[at].side].AccessKeyId, alias, 1)})
							}
						}
						if at == creates[1] {
							scenarios = append(scenarios, scenario{name: "extra-key-alias", at: at, status: 200, body: strings.Replace(plan[at].body, *extras[1].AccessKeyId, *extras[0].AccessKeyId, 1)})
						}
					}
					// Corrupt each checked response shape in both normal preservation and
					// final restoration; weak global snapshots deliberately aren't claimed
					// to validate every bootstrap/peer field.
					for _, start := range []int{37, normalEnd + 5, normalEnd + 25} {
						for at := start; at < start+len(state(plan[start].side, start == 37)); at++ {
							v := plan[at]
							for field, change := range [][2]string{{"<UserName>isolation-user</UserName>", "<UserName>wrong</UserName>"}, {"<UserId>user-", "<UserId>changed-"}, {"<RoleId>role-", "<RoleId>changed-"}, {"<RoleName>isolation-role</RoleName>", "<RoleName>wrong</RoleName>"}, {"<Path>/</Path>", "<Path>/wrong/</Path>"}, {"2026-10-06", "2026-10-07"}, {"<MaxSessionDuration>3600</MaxSessionDuration>", "<MaxSessionDuration>7200</MaxSessionDuration>"}, {"<Status>Active</Status>", "<Status>Inactive</Status>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"<member>read</member>", "<member>wrong</member>"}, {"<PolicyName>read</PolicyName>", "<PolicyName>wrong</PolicyName>"}, {"<PolicyDocument>", "<PolicyDocument>changed"}, {"<AssumeRolePolicyDocument>", "<AssumeRolePolicyDocument>changed"}, {"<Account>", "<Account>9"}, {"<Arn>", "<Arn>changed"}, {"<AccessKeyId>", "<AccessKeyId>changed"}} {
								body := strings.Replace(v.body, change[0], change[1], 1)
								if body != v.body {
									// The first six reads only compare IDs/ARNs, keys/status
									// and policy/trust text. Other fields are checked later.
									if at < start+6 {
										allowed := map[string][]int{"ListUsers": {1, 8, 14}, "ListRoles": {2, 8, 14}, "ListAccessKeys": {7, 8, 15}, "GetUserPolicy": {11}, "GetRolePolicy": {11}, "GetRole": {12}}
										if !slices.Contains(allowed[v.action], field) {
											continue
										}
									}
									scenarios = append(scenarios, scenario{name: fmt.Sprintf("field-%d-%d", at, field), at: at, status: 200, body: body})
								}
							}
						}
					}
					for at, v := range plan[:normalEnd] {
						if v.params.Get("MaxItems") == "1" && v.status == 200 {
							for field, change := range [][2]string{{"<IsTruncated>true</IsTruncated>", "<IsTruncated>false</IsTruncated>"}, {"<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated>"}, {"<Marker>", "<WrongMarker>"}, {"</Marker>", "</WrongMarker>"}, {"</" + v.action + "Result>", "<Marker>unexpected</Marker></" + v.action + "Result>"}, {"<member>", "<member>wrong"}} {
								if field == 4 && strings.Contains(v.body, "<IsTruncated>true</IsTruncated>") {
									continue
								}
								if field == 5 && v.action == "ListAccessKeys" {
									change = [2]string{"<UserName>isolation-user</UserName>", "<UserName>wrong</UserName>"}
								}
								body := strings.Replace(v.body, change[0], change[1], 1)
								if body != v.body {
									scenarios = append(scenarios, scenario{name: fmt.Sprintf("page-%d-%d", at, field), at: at, status: 200, body: body})
								}
							}
						}
					}
				}
				for _, tc := range scenarios {
					t.Run(tc.name, func(t *testing.T) {
						t.Parallel()
						steps := slices.Clone(plan)
						finalStart := normalEnd
						if tc.at >= 0 {
							steps[tc.at].status, steps[tc.at].body = tc.status, tc.body
							end := tc.at + 1
							if !tc.canceled && plan[tc.at].failureEnd > end {
								end = plan[tc.at].failureEnd
							}
							if tc.at < normalEnd {
								steps = steps[:end]
								finalStart = -1
								if tc.at >= 34 {
									owned := [2]bool{creates[0] < tc.at, creates[1] < tc.at}
									finalStart = len(steps)
									unresolved := -1
									if tc.unresolved {
										unresolved = plan[tc.at].side
									}
									steps = append(steps, cleanup(owned, unresolved)...)
								}
							} else if tc.at >= normalEnd+5 && tc.at < normalEnd+20 {
								// Stop only this side's failed preservation. Peer cleanup is independent.
								steps = append(steps[:end], plan[normalEnd+20:]...)
							} else if tc.at >= normalEnd+25 {
								steps = steps[:end]
							}
						}
						type callerKey struct{}
						ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerKey{}, true))
						defer cancel()
						index := 0
						client := &http.Client{Transport: sdkErrorTransport(func(r *http.Request) (*http.Response, error) {
							if index >= len(steps) {
								t.Fatalf("unexpected foreign-cursor request %d", index)
							}
							at, v := index, steps[index]
							index++
							if r.Context().Err() != nil {
								t.Fatal("cleanup used canceled context")
							}
							if finalStart >= 0 && at >= finalStart {
								deadline, ok := r.Context().Deadline()
								if !ok || time.Until(deadline) > 20*time.Second || r.Context().Value(callerKey{}) != nil {
									t.Fatal("cleanup lacks fresh bounded background context")
								}
							} else if r.Context().Value(callerKey{}) != true {
								t.Fatal("normal request lost caller context")
							}
							data, e := io.ReadAll(r.Body)
							got, parseErr := url.ParseQuery(string(data))
							version, service, endpoint := "2010-05-08", "iam", seeds[v.side].fixture.bundle.IAMEndpoint
							if v.action == "GetCallerIdentity" {
								version, service, endpoint = "2011-06-15", "sts", seeds[v.side].fixture.bundle.STSEndpoint
							}
							want := url.Values{"Action": {v.action}, "Version": {version}}
							for k, val := range v.params {
								want[k] = val
							}
							if e != nil || parseErr != nil || !reflect.DeepEqual(got, want) || r.Method != "POST" || r.URL.String() != endpoint || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+v.signer.AccessKeyID+"/") || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/"+service+"/aws4_request") || r.Header.Get("X-Amz-Security-Token") != v.signer.SessionToken {
								t.Fatalf("request %d differs from independent foreign-cursor oracle (%s)", at, v.action)
							}
							if tc.lost && at == tc.at {
								if tc.canceled {
									cancel()
									return nil, context.Canceled
								}
								return nil, context.DeadlineExceeded
							}
							header := requestID
							if at == tc.at && tc.header != "" {
								header = tc.header
							}
							return &http.Response{StatusCode: v.status, Header: http.Header{"X-Amzn-Requestid": {header}}, Body: io.NopCloser(strings.NewReader(v.body)), Request: r}, nil
						})}
						actual := seeds
						for i := range actual {
							b := actual[i].fixture.bundle
							config := func(c aws.Credentials) aws.Config {
								return aws.Config{Region: b.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}
							}
							actual[i].clients = operatorClients{bootstrap: roots[i], iam: iam.NewFromConfig(config(roots[i]), func(o *iam.Options) { o.BaseEndpoint = aws.String(b.IAMEndpoint) }), stsFor: func(c aws.Credentials) *sts.Client {
								return sts.NewFromConfig(config(c), func(o *sts.Options) { o.BaseEndpoint = aws.String(b.STSEndpoint) })
							}}
						}
						if checkForeignCursorIsolation(ctx, actual[0], actual[1]) != tc.pass || index != len(steps) {
							t.Fatalf("foreign-cursor result/request bound differs: used %d expected %d", index, len(steps))
						}
					})
				}
			})
		}
	}
}

func TestForeignCursorIsolationPreflightGuards(t *testing.T) {
	for _, side := range []int{0, 1} {
		for _, mode := range []string{"missing-admin", "missing-factory", "missing-account", "missing-iam-endpoint", "missing-sts-endpoint", "missing-user", "missing-role", "missing-key", "wrong-user", "wrong-user-path", "wrong-user-arn", "missing-user-date", "missing-user-id", "wrong-source-id", "wrong-source-secret", "source-token", "inactive-key", "wrong-key-target", "missing-key-date", "wrong-role-name", "wrong-role-path", "wrong-role-arn", "wrong-role-id", "missing-role-date", "wrong-trust", "wrong-role-duration", "short-session-id", "short-session-secret", "short-session-token", "session-is-source", "short-root-id", "short-root-secret", "root-token", "shared-client", "shared-iam-endpoint", "shared-sts-endpoint", "shared-source-key", "shared-session-key"} {
			t.Run(fmt.Sprintf("side-%d-%s", side, mode), func(t *testing.T) {
				date := time.Date(2026, 10, 6, 0, 0, 0, 0, time.UTC)
				var seeds [2]isolationSeed
				noRequests := &http.Client{Transport: sdkErrorTransport(func(*http.Request) (*http.Response, error) {
					t.Fatal("invalid isolation fixture performed a public request")
					return nil, context.Canceled
				})}
				for i := range seeds {
					account := "000000000001"
					userARN, roleARN := "arn:aws:iam::"+account+":user/isolation-user", "arn:aws:iam::"+account+":role/isolation-role"
					key := &types.AccessKey{UserName: aws.String("isolation-user"), AccessKeyId: aws.String(strings.Repeat(string(rune('C'+i)), 20)), SecretAccessKey: aws.String(strings.Repeat("c", 40)), Status: types.StatusTypeActive, CreateDate: &date}
					seeds[i] = isolationSeed{
						fixture: Fixture{bundle: Bundle{Account: account, IAMEndpoint: fmt.Sprintf("https://127.0.0.1:%d/", 1+2*i), STSEndpoint: fmt.Sprintf("https://127.0.0.1:%d/", 2+2*i)}},
						clients: operatorClients{iam: iam.NewFromConfig(aws.Config{HTTPClient: noRequests}), bootstrap: aws.Credentials{AccessKeyID: strings.Repeat(string(rune('A'+i)), 20), SecretAccessKey: strings.Repeat("a", 40)}, stsFor: func(aws.Credentials) *sts.Client { return sts.NewFromConfig(aws.Config{HTTPClient: noRequests}) }},
						userID:  "user", userARN: userARN, roleID: "role", roleARN: roleARN,
						user:      aws.Credentials{AccessKeyID: *key.AccessKeyId, SecretAccessKey: *key.SecretAccessKey},
						session:   aws.Credentials{AccessKeyID: strings.Repeat(string(rune('S'+i)), 20), SecretAccessKey: strings.Repeat("s", 40), SessionToken: strings.Repeat("t", 48)},
						knownKey:  key,
						knownUser: &types.User{UserName: aws.String("isolation-user"), Path: aws.String("/"), UserId: aws.String("user"), Arn: aws.String(userARN), CreateDate: &date},
						knownRole: &types.Role{RoleName: aws.String("isolation-role"), Path: aws.String("/"), RoleId: aws.String("role"), Arn: aws.String(roleARN), CreateDate: &date, AssumeRolePolicyDocument: aws.String(url.QueryEscape(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + userARN + `"}}}`)), MaxSessionDuration: aws.Int32(3600)},
					}
				}
				s := &seeds[side]
				switch mode {
				case "missing-admin":
					s.clients.iam = nil
				case "missing-factory":
					s.clients.stsFor = nil
				case "missing-account":
					s.fixture.bundle.Account = ""
				case "missing-iam-endpoint":
					s.fixture.bundle.IAMEndpoint = ""
				case "missing-sts-endpoint":
					s.fixture.bundle.STSEndpoint = ""
				case "missing-user":
					s.knownUser = nil
				case "missing-role":
					s.knownRole = nil
				case "missing-key":
					s.knownKey = nil
				case "wrong-user":
					s.knownUser.UserName = aws.String("other")
				case "wrong-user-path":
					s.knownUser.Path = aws.String("/other/")
				case "wrong-user-arn":
					s.knownUser.Arn = aws.String("wrong")
				case "missing-user-date":
					s.knownUser.CreateDate = nil
				case "missing-user-id":
					s.userID = ""
				case "wrong-source-id":
					s.user.AccessKeyID = strings.Repeat("Z", 20)
				case "wrong-source-secret":
					s.user.SecretAccessKey = strings.Repeat("z", 40)
				case "source-token":
					s.user.SessionToken = "unexpected"
				case "inactive-key":
					s.knownKey.Status = types.StatusTypeInactive
				case "wrong-key-target":
					s.knownKey.UserName = aws.String("other")
				case "missing-key-date":
					s.knownKey.CreateDate = nil
				case "wrong-role-name":
					s.knownRole.RoleName = aws.String("other")
				case "wrong-role-path":
					s.knownRole.Path = aws.String("/other/")
				case "wrong-role-arn":
					s.knownRole.Arn = aws.String("wrong")
				case "wrong-role-id":
					s.roleID = "wrong"
				case "missing-role-date":
					s.knownRole.CreateDate = nil
				case "wrong-trust":
					s.knownRole.AssumeRolePolicyDocument = aws.String("{}")
				case "wrong-role-duration":
					s.knownRole.MaxSessionDuration = aws.Int32(7200)
				case "short-session-id":
					s.session.AccessKeyID = "short"
				case "short-session-secret":
					s.session.SecretAccessKey = "short"
				case "short-session-token":
					s.session.SessionToken = "short"
				case "session-is-source":
					s.session.AccessKeyID = s.user.AccessKeyID
				case "short-root-id":
					s.clients.bootstrap.AccessKeyID = "short"
				case "short-root-secret":
					s.clients.bootstrap.SecretAccessKey = "short"
				case "root-token":
					s.clients.bootstrap.SessionToken = "unexpected"
				case "shared-client":
					s.clients.iam = seeds[1-side].clients.iam
				case "shared-iam-endpoint":
					s.fixture.bundle.IAMEndpoint = seeds[1-side].fixture.bundle.IAMEndpoint
				case "shared-sts-endpoint":
					s.fixture.bundle.STSEndpoint = seeds[1-side].fixture.bundle.STSEndpoint
				case "shared-source-key":
					s.user.AccessKeyID = seeds[1-side].user.AccessKeyID
					s.knownKey.AccessKeyId = aws.String(s.user.AccessKeyID)
				case "shared-session-key":
					s.session.AccessKeyID = seeds[1-side].session.AccessKeyID
				}
				if checkForeignCursorIsolation(context.Background(), seeds[0], seeds[1]) {
					t.Fatal("invalid isolation fixture accepted")
				}
			})
		}
	}
}
