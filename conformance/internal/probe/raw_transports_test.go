// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

func TestRawTransportDecodeOperationFields(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, action := range successActions {
		t.Run(action, func(t *testing.T) {
			service, body := successFixture(action)
			got, ok := decodeRawResult([]byte(body), service, action, id)
			if !ok {
				t.Fatal("valid independent fixture rejected")
			}
			switch action {
			case "CreateUser", "GetUser":
				if got.User == nil || aws.ToString(got.User.UserId) != "synthetic-user" || !validCreateDate(got.User.CreateDate) {
					t.Fatal("complete user not decoded")
				}
			case "CreateRole", "GetRole":
				if got.Role == nil || aws.ToString(got.Role.RoleId) != "synthetic-role" || aws.ToInt32(got.Role.MaxSessionDuration) != 3600 {
					t.Fatal("complete role not decoded")
				}
			case "CreateAccessKey":
				if got.AccessKey == nil || aws.ToString(got.AccessKey.SecretAccessKey) != "synthetic-secret" {
					t.Fatal("creation secret not decoded")
				}
			case "ListUsers":
				if len(got.Users) != 1 || aws.ToString(got.Users[0].UserId) != "synthetic-user" {
					t.Fatal("user members not decoded")
				}
			case "ListRoles":
				if len(got.Roles) != 1 || aws.ToString(got.Roles[0].RoleId) != "synthetic-role" {
					t.Fatal("role members not decoded")
				}
			case "ListAccessKeys":
				if len(got.Keys) != 1 || aws.ToString(got.Keys[0].AccessKeyId) != "synthetic-key" {
					t.Fatal("key metadata not decoded")
				}
			case "ListUserPolicies", "ListRolePolicies":
				if !reflect.DeepEqual(got.PolicyNames, []string{"read", "second"}) {
					t.Fatal("policy names not decoded")
				}
			case "GetUserPolicy":
				if aws.ToString(got.UserName) != "synthetic" || aws.ToString(got.PolicyName) != "read" || aws.ToString(got.PolicyDocument) != "%7B%7D" {
					t.Fatal("user policy not decoded")
				}
			case "GetRolePolicy":
				if aws.ToString(got.RoleName) != "synthetic" || aws.ToString(got.PolicyName) != "read" || aws.ToString(got.PolicyDocument) != "%7B%7D" {
					t.Fatal("role policy not decoded")
				}
			case "GetCallerIdentity":
				if aws.ToString(got.Account) != "123456789012" || aws.ToString(got.UserId) != "synthetic-user" || aws.ToString(got.Arn) == "" {
					t.Fatal("identity not decoded")
				}
			case "AssumeRole":
				if got.Credentials == nil || got.AssumedRoleUser == nil || !validCreateDate(got.Credentials.Expiration) || got.PackedPolicySize == nil || *got.PackedPolicySize != 0 {
					t.Fatal("session not decoded")
				}
			default:
				if !reflect.DeepEqual(got, rawQueryResult{}) {
					t.Fatal("empty mutation result was fabricated")
				}
			}
			metadata := "<ResponseMetadata><RequestId>" + id + "</RequestId></ResponseMetadata>"
			without := strings.Replace(body, metadata, "", 1)
			end := strings.Index(without, ">") + 1
			reordered := without[:end] + metadata + without[end:]
			second, accepted := decodeRawResult([]byte(reordered), service, action, id)
			if !accepted || !reflect.DeepEqual(got, second) {
				t.Fatal("metadata ordering changed decoded fields")
			}
			for _, corrupt := range []string{strings.Replace(body, id, strings.Repeat("b", 32), 1), strings.Replace(body, queryNamespace(service), "urn:wrong", 1), strings.Replace(body, "<ResponseMetadata>", "<Unexpected>value</Unexpected><ResponseMetadata>", 1)} {
				if _, accepted := decodeRawResult([]byte(corrupt), service, action, id); accepted {
					t.Fatal("corrupt envelope accepted")
				}
			}
		})
	}
}

const rawTestID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func rawTestResponse(action, body string) string {
	service := "iam"
	if action == "GetCallerIdentity" || action == "AssumeRole" {
		service = "sts"
	}
	if body != "" {
		body = "<" + action + "Result>" + body + "</" + action + "Result>"
	}
	return "<" + action + `Response xmlns="` + queryNamespace(service) + `">` + body + "<ResponseMetadata><RequestId>" + rawTestID + "</RequestId></ResponseMetadata></" + action + "Response>"
}
func rawTestReply(r *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"X-Amzn-Requestid": {rawTestID}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}
func rawTestParams(t *testing.T, r *http.Request) url.Values {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal("request body unreadable")
	}
	encoded := string(body)
	if r.Method == "GET" {
		if encoded != "" {
			t.Fatal("GET has a body")
		}
		encoded = r.URL.RawQuery
	} else if r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatal("incorrect method or parameter source")
	}
	params, err := url.ParseQuery(encoded)
	if err != nil {
		t.Fatal("parameters malformed")
	}
	return params
}

// Independent HMAC verification: no SDK signer or product verifier constructs
// expected signatures. This checks actual query/body bytes and signed headers.
func rawTestSignature(r *http.Request, body, secret, service string) bool {
	auth := r.Header.Get("Authorization")
	pieces := strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), ", ")
	if len(pieces) != 3 {
		return false
	}
	credential := strings.Split(strings.TrimPrefix(pieces[0], "Credential="), "/")
	if len(credential) != 5 || credential[2] != "us-east-1" || credential[3] != service || credential[4] != "aws4_request" {
		return false
	}
	signed := strings.TrimPrefix(pieces[1], "SignedHeaders=")
	var headers strings.Builder
	for _, name := range strings.Split(signed, ";") {
		value := r.Header.Get(name)
		if name == "content-length" {
			value = strconv.FormatInt(r.ContentLength, 10)
		}
		if name == "host" {
			value = r.URL.Host
		}
		headers.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	hash := func(value string) string { sum := sha256.Sum256([]byte(value)); return hex.EncodeToString(sum[:]) }
	query := strings.ReplaceAll(r.URL.Query().Encode(), "+", "%20")
	canonical := r.Method + "\n/\n" + query + "\n" + headers.String() + "\n" + signed + "\n" + hash(body)
	scope := strings.Join(credential[1:], "/")
	sign := func(key []byte, value string) []byte {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(value))
		return mac.Sum(nil)
	}
	key := sign([]byte("AWS4"+secret), credential[1])
	for _, value := range credential[2:] {
		key = sign(key, value)
	}
	expected := hex.EncodeToString(sign(key, "AWS4-HMAC-SHA256\n"+r.Header.Get("X-Amz-Date")+"\n"+scope+"\n"+hash(canonical)))
	return hmac.Equal([]byte(expected), []byte(strings.TrimPrefix(pieces[2], "Signature=")))
}

func TestRawTransportMethodParametersAndSignature(t *testing.T) {
	credentials := aws.Credentials{AccessKeyID: "AAAAAAAAAAAAAAAAAAAA", SecretAccessKey: "synthetic-secret", SessionToken: "synthetic-token"}
	params := url.Values{"UserName": {"a +,&<user>"}}
	for _, method := range []string{"GET", "POST"} {
		t.Run(method, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: rawTransportTestRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(body)))
				got := rawTestParams(t, r)
				want := url.Values{"Action": {"GetUser"}, "Version": {"2010-05-08"}, "UserName": {"a +,&<user>"}}
				if r.Method != method || r.URL.Host != "127.0.0.1:1" || !reflect.DeepEqual(got, want) || r.Header.Get("X-Amz-Security-Token") != credentials.SessionToken || !rawTestSignature(r, string(body), credentials.SecretAccessKey, "iam") {
					t.Fatal("raw method/parameters/Host/token/signature differ")
				}
				if rawTestSignature(r, string(body)+"tamper", credentials.SecretAccessKey, "iam") || rawTestSignature(r, string(body), "wrong-secret", "iam") || rawTestSignature(r, string(body), credentials.SecretAccessKey, "sts") {
					t.Fatal("tampered request verified")
				}
				_, response := successFixture("GetUser")
				return rawTestReply(r, 200, response), nil
			})}
			lab := rawTransportLab{client: client, method: method, bundle: Bundle{IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/", Region: "us-east-1"}}
			result, ok := lab.request(context.Background(), "GetUser", params, credentials)
			if !ok || result.User == nil || calls != 1 || !reflect.DeepEqual(params, url.Values{"UserName": {"a +,&<user>"}}) {
				t.Fatal("request failed or mutated caller parameters")
			}
			lab.method = "PATCH"
			if _, ok := lab.request(context.Background(), "GetUser", params, credentials); ok || calls != 1 {
				t.Fatal("unsupported method reached network")
			}
		})
	}
}

func rawTestAdmin(client *http.Client, bundle Bundle, credentials aws.Credentials) *iam.Client {
	return iam.NewFromConfig(aws.Config{Region: bundle.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *iam.Options) { o.BaseEndpoint = aws.String(bundle.IAMEndpoint) })
}
func rawTestIdentity(user string) string {
	return rawTestResponse("GetCallerIdentity", "<Account>123456789012</Account><UserId>"+user+"</UserId><Arn>arn:aws:iam::123456789012:user/"+user+"</Arn>")
}

func TestRawTransportNegativeStateAndIdentity(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		for _, fault := range []string{"valid", "wrong-code", "wrong-status", "wrong-header", "changed-state", "changed-identity", "transport"} {
			t.Run(method+"-"+fault, func(t *testing.T) {
				negative := false
				credentials := aws.Credentials{AccessKeyID: "AAAAAAAAAAAAAAAAAAAA", SecretAccessKey: "synthetic-secret"}
				bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
				client := &http.Client{Transport: rawTransportTestRoundTrip(func(r *http.Request) (*http.Response, error) {
					p := rawTestParams(t, r)
					action := p.Get("Action")
					switch action {
					case "ListUsers":
						members := ""
						if negative && fault == "changed-state" {
							members = "<member><Path>/</Path><UserName>extra</UserName><UserId>extra-id</UserId><Arn>arn:aws:iam::123456789012:user/extra</Arn><CreateDate>2026-10-04T00:00:00Z</CreateDate></member>"
						}
						return rawTestReply(r, 200, rawTestResponse(action, "<Users>"+members+"</Users><IsTruncated>false</IsTruncated>")), nil
					case "ListRoles":
						return rawTestReply(r, 200, rawTestResponse(action, "<Roles></Roles><IsTruncated>false</IsTruncated>")), nil
					case "ListAccessKeys":
						return rawTestReply(r, 200, rawTestResponse(action, "<AccessKeyMetadata></AccessKeyMetadata><IsTruncated>false</IsTruncated>")), nil
					case "ListUserPolicies":
						return rawTestReply(r, 200, rawTestResponse(action, "<PolicyNames></PolicyNames><IsTruncated>false</IsTruncated>")), nil
					case "GetCallerIdentity":
						user := "bootstrap"
						if negative && fault == "changed-identity" {
							user = "other"
						}
						return rawTestReply(r, 200, rawTestIdentity(user)), nil
					case "CreateUser":
						if r.Method != method || p.Get("UserName") != "owned" || p.Get("UnsupportedRawField") != "reject" {
							t.Fatal("negative inventory differs")
						}
						negative = true
						if fault == "transport" {
							return nil, fmt.Errorf("synthetic transport failure")
						}
						code, status := "ValidationError", 400
						if fault == "wrong-code" {
							code = "AccessDenied"
						}
						if fault == "wrong-status" {
							status = 403
						}
						reply := rawTestReply(r, status, syntheticError(queryNamespace("iam"), "Sender", code, rawTestID))
						if fault == "wrong-header" {
							reply.Header.Set("X-Amzn-Requestid", strings.Repeat("b", 32))
						}
						return reply, nil
					default:
						t.Fatal("unexpected synthetic request")
						return nil, nil
					}
				})}
				lab := rawTransportLab{rawTestAdmin(client, bundle, credentials), client, credentials, bundle, method}
				if got := lab.negative(context.Background(), "CreateUser", url.Values{"UserName": {"owned"}}, credentials); got != (fault == "valid") {
					t.Fatal("negative control admitted a fault or rejected valid response")
				}
			})
		}
	}
}

func TestRawTransportLostResponseCancellationAndCleanup(t *testing.T) {
	// Independent fixed prefix plan stops at the first allocation. The finalizer
	// must use a fresh context, reconcile an unknown committed user, continue after
	// failures and never touch the preexisting proposed name.
	for _, fault := range []string{"lost-create", "cancel-create", "corrupt-create", "preexisting-user", "preexisting-role", "cleanup-delete", "cleanup-inventory", "unknown-policy"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			credentials := aws.Credentials{AccessKeyID: "AAAAAAAAAAAAAAAAAAAA", SecretAccessKey: "synthetic-secret"}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
			allocated, cleanup := false, false
			deleted := map[string]bool{}
			requests := 0
			missing := func(r *http.Request) (*http.Response, error) {
				return rawTestReply(r, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", rawTestID)), nil
			}
			client := &http.Client{Transport: rawTransportTestRoundTrip(func(r *http.Request) (*http.Response, error) {
				requests++
				if requests > 45 {
					t.Fatal("unbounded failure cleanup")
				}
				p := rawTestParams(t, r)
				action := p.Get("Action")
				if allocated && r.Context().Err() != nil {
					t.Fatal("canceled context reused for cleanup")
				}
				switch action {
				case "ListUsers":
					members := ""
					if cleanup && fault == "cleanup-inventory" {
						members = "<member><Path>/</Path><UserName>extra</UserName><UserId>extra-id</UserId><Arn>arn:aws:iam::123456789012:user/extra</Arn><CreateDate>2026-10-04T00:00:00Z</CreateDate></member>"
					}
					return rawTestReply(r, 200, rawTestResponse(action, "<Users>"+members+"</Users><IsTruncated>false</IsTruncated>")), nil
				case "ListRoles":
					return rawTestReply(r, 200, rawTestResponse(action, "<Roles></Roles><IsTruncated>false</IsTruncated>")), nil
				case "GetUser":
					if !allocated && fault == "preexisting-user" {
						_, body := successFixture(action)
						return rawTestReply(r, 200, body), nil
					}
					return missing(r)
				case "GetRole":
					if !allocated && fault == "preexisting-role" {
						_, body := successFixture(action)
						return rawTestReply(r, 200, body), nil
					}
					return missing(r)
				case "GetCallerIdentity":
					return rawTestReply(r, 200, rawTestIdentity("bootstrap")), nil
				case "CreateUser":
					if p.Get("UnsupportedRawField") != "" {
						return rawTestReply(r, 400, syntheticError(queryNamespace("iam"), "Sender", "ValidationError", rawTestID)), nil
					}
					allocated = true
					if fault == "cancel-create" {
						cancel()
					}
					if fault == "corrupt-create" {
						_, body := successFixture(action)
						return rawTestReply(r, 200, body), nil
					}
					return nil, fmt.Errorf("synthetic lost allocation response")
				case "ListRolePolicies":
					cleanup = true
					return missing(r)
				case "DeleteRole":
					deleted["role"] = true
					return missing(r)
				case "ListUserPolicies":
					names := ""
					if fault == "unknown-policy" {
						names = "<member>unowned</member>"
					}
					return rawTestReply(r, 200, rawTestResponse(action, "<PolicyNames>"+names+"</PolicyNames><IsTruncated>false</IsTruncated>")), nil
				case "ListAccessKeys":
					return rawTestReply(r, 200, rawTestResponse(action, "<AccessKeyMetadata></AccessKeyMetadata><IsTruncated>false</IsTruncated>")), nil
				case "DeleteUser":
					deleted["user"] = true
					if fault == "cleanup-delete" {
						return rawTestReply(r, 409, syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", rawTestID)), nil
					}
					return rawTestReply(r, 200, rawTestResponse(action, "")), nil
				default:
					t.Fatal("unexpected failure/cleanup request")
					return nil, nil
				}
			})}
			lab := rawTransportLab{rawTestAdmin(client, bundle, credentials), client, credentials, bundle, "GET"}
			if lab.lifecycle(ctx, "owned") {
				t.Fatal("failed allocation or cleanup accepted")
			}
			if fault == "preexisting-user" || fault == "preexisting-role" {
				if len(deleted) != 0 {
					t.Fatal("preexisting name was deleted")
				}
			} else if !deleted["user"] || !deleted["role"] || !cleanup {
				t.Fatal("cleanup did not continue through all owned names")
			}
		})
	}
}

func TestRawTransportPageMarkersAndCompleteMembers(t *testing.T) {
	for _, fault := range []string{"valid", "repeated-marker", "wrong-member", "wrong-final", "transport"} {
		t.Run(fault, func(t *testing.T) {
			index := 0
			calls := 0
			client := &http.Client{Transport: rawTransportTestRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				return rawTestReply(r, 200, rawTestResponse("ListUserPolicies", "<PolicyNames><member>other</member><member>read</member></PolicyNames><IsTruncated>false</IsTruncated>")), nil
			})}
			lab := rawTransportLab{client: client, method: "GET", bundle: Bundle{IAMEndpoint: "https://127.0.0.1:1/", Region: "us-east-1"}}
			call := func(action string, p url.Values, c aws.Credentials, verify func(rawQueryResult) bool) bool {
				index++
				if action != "ListUserPolicies" || p.Get("MaxItems") != "1" || p.Get("UserName") != "owned" || (index == 1 && p.Get("Marker") != "") || (index == 2 && p.Get("Marker") != "opaque-first") {
					t.Fatal("page parameters or opaque forwarding differ")
				}
				if fault == "transport" && index == 2 {
					return false
				}
				r := rawQueryResult{PolicyNames: []string{"other"}, IsTruncated: true, Marker: aws.String("opaque-first")}
				if index == 2 {
					r = rawQueryResult{PolicyNames: []string{"read"}}
					if fault == "repeated-marker" {
						r.IsTruncated = true
						r.Marker = aws.String("opaque-first")
					}
					if fault == "wrong-member" {
						r.PolicyNames[0] = "different"
					}
					if fault == "wrong-final" {
						r.Marker = aws.String("unexpected")
					}
				}
				return verify(r)
			}
			passed := lab.pages(context.Background(), "ListUserPolicies", url.Values{"UserName": {"owned"}}, aws.Credentials{}, rawQueryResult{PolicyNames: []string{"other", "read"}}, call)
			if passed != (fault == "valid") || index > 2 || calls > 1 {
				t.Fatal("page fault accepted or traversal unbounded")
			}
		})
	}
}

type rawTransportTestRoundTrip func(*http.Request) (*http.Response, error)

func (f rawTransportTestRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRawTransportCleanupRejectsFailuresAndContinues(t *testing.T) {
	for _, fault := range []string{"valid", "role-policy-delete", "role-delete", "user-policy-delete", "key-delete", "user-delete", "unknown-policy", "bad-key-metadata", "bad-key-id", "bad-key-status"} {
		t.Run(fault, func(t *testing.T) {
			credentials := aws.Credentials{AccessKeyID: "AAAAAAAAAAAAAAAAAAAA", SecretAccessKey: "synthetic-secret"}
			bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/"}
			deletions := map[string]int{}
			client := &http.Client{Transport: rawTransportTestRoundTrip(func(r *http.Request) (*http.Response, error) {
				p := rawTestParams(t, r)
				action := p.Get("Action")
				if strings.Contains(action, "Role") && p.Get("RoleName") != "owned-role" || strings.Contains(action, "User") && p.Get("UserName") != "owned-user" || strings.Contains(action, "AccessKey") && p.Get("UserName") != "owned-user" {
					t.Fatal("cleanup targeted unowned name")
				}
				switch action {
				case "ListRolePolicies", "ListUserPolicies":
					names := "<member>other</member><member>read</member>"
					if fault == "unknown-policy" {
						names = "<member>unowned</member>"
					}
					return rawTestReply(r, 200, rawTestResponse(action, "<PolicyNames>"+names+"</PolicyNames><IsTruncated>false</IsTruncated>")), nil
				case "ListAccessKeys":
					name := "owned-user"
					if fault == "bad-key-metadata" {
						name = "unowned"
					}
					body := "<AccessKeyMetadata><member><UserName>" + name + "</UserName><AccessKeyId>BBBBBBBBBBBBBBBBBBBB</AccessKeyId><Status>Active</Status><CreateDate>2026-10-04T00:00:00Z</CreateDate></member></AccessKeyMetadata><IsTruncated>false</IsTruncated>"
					if fault == "bad-key-id" {
						body = strings.Replace(body, "BBBBBBBBBBBBBBBBBBBB", strings.Repeat("!", 20), 1)
					}
					if fault == "bad-key-status" {
						body = strings.Replace(body, "<Status>Active</Status>", "<Status>Unknown</Status>", 1)
					}
					return rawTestReply(r, 200, rawTestResponse(action, body)), nil
				case "GetUser", "GetRole":
					return rawTestReply(r, 404, syntheticError(queryNamespace("iam"), "Sender", "NoSuchEntity", rawTestID)), nil
				case "DeleteRolePolicy", "DeleteRole", "DeleteUserPolicy", "DeleteAccessKey", "DeleteUser":
					deletions[action]++
					if strings.Contains(action, "Policy") && p.Get("PolicyName") != "other" && p.Get("PolicyName") != "read" {
						t.Fatal("cleanup deleted unknown policy")
					}
					failures := map[string]string{"role-policy-delete": "DeleteRolePolicy", "role-delete": "DeleteRole", "user-policy-delete": "DeleteUserPolicy", "key-delete": "DeleteAccessKey", "user-delete": "DeleteUser"}
					if action == failures[fault] {
						return rawTestReply(r, 409, syntheticError(queryNamespace("iam"), "Sender", "DeleteConflict", rawTestID)), nil
					}
					return rawTestReply(r, 200, rawTestResponse(action, "")), nil
				default:
					t.Fatal("unexpected cleanup operation")
					return nil, nil
				}
			})}
			passed := cleanupRawNames(context.Background(), rawTestAdmin(client, bundle, credentials), "owned-user", "owned-role")
			if passed != (fault == "valid") || deletions["DeleteRole"] != 1 || deletions["DeleteUser"] != 1 {
				t.Fatal("cleanup failure accepted or deletion sequence stopped")
			}
			if !strings.HasPrefix(fault, "bad-key-") && deletions["DeleteAccessKey"] != 1 {
				t.Fatal("cleanup skipped key after earlier failure")
			}
			if strings.HasPrefix(fault, "bad-key-") && deletions["DeleteAccessKey"] != 0 {
				t.Fatal("cleanup deleted unvalidated key")
			}
		})
	}
}

func TestRawTransportIdentityAuthenticationNegative(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		for _, fault := range []string{"valid", "wrong-code", "wrong-status", "transport"} {
			t.Run(method+"-"+fault, func(t *testing.T) {
				credentials := aws.Credentials{AccessKeyID: "AAAAAAAAAAAAAAAAAAAA", SecretAccessKey: "synthetic-secret", SessionToken: "synthetic-session-token"}
				bundle := Bundle{Account: "123456789012", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1/", STSEndpoint: "https://127.0.0.1:2/"}
				denied := 0
				client := &http.Client{Transport: rawTransportTestRoundTrip(func(r *http.Request) (*http.Response, error) {
					body, _ := io.ReadAll(r.Body)
					r.Body = io.NopCloser(strings.NewReader(string(body)))
					p := rawTestParams(t, r)
					action := p.Get("Action")
					switch action {
					case "ListUsers":
						return rawTestReply(r, 200, rawTestResponse(action, "<Users></Users><IsTruncated>false</IsTruncated>")), nil
					case "ListRoles":
						return rawTestReply(r, 200, rawTestResponse(action, "<Roles></Roles><IsTruncated>false</IsTruncated>")), nil
					case "GetCallerIdentity":
						if r.Method != method || r.Header.Get("X-Amz-Security-Token") != credentials.SessionToken || !reflect.DeepEqual(p, url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}}) {
							t.Fatal("identity authentication control differs")
						}
						if rawTestSignature(r, string(body), credentials.SecretAccessKey, "sts") {
							return rawTestReply(r, 200, rawTestIdentity("session")), nil
						}
						if !rawTestSignature(r, string(body), credentials.SecretAccessKey+"-invalid", "sts") {
							t.Fatal("invalid-secret control has unexpected signature")
						}
						denied++
						if fault == "transport" {
							return nil, fmt.Errorf("synthetic identity transport failure")
						}
						code, status := "SignatureDoesNotMatch", 403
						if fault == "wrong-code" {
							code = "UnrecognizedClientException"
						}
						if fault == "wrong-status" {
							status = 400
						}
						return rawTestReply(r, status, syntheticError(queryNamespace("sts"), "Sender", code, rawTestID)), nil
					default:
						t.Fatal("unexpected identity-control request")
						return nil, nil
					}
				})}
				lab := rawTransportLab{rawTestAdmin(client, bundle, credentials), client, credentials, bundle, method}
				if lab.negative(context.Background(), "GetCallerIdentity", url.Values{}, credentials) != (fault == "valid") || denied != 1 {
					t.Fatal("wrong identity rejection admitted")
				}
			})
		}
	}
}
