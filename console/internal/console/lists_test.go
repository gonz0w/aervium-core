// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const listUserZed = `<member><Path>/team/</Path><UserName>Zed</UserName><UserId>INDEPENDENT_USER1</UserId><Arn>arn:aws:iam::123456789012:user/team/Zed</Arn><CreateDate>2026-10-01T01:02:03Z</CreateDate></member>`
const listUserAlpha = `<member><Path>/team/</Path><UserName>alpha</UserName><UserId>INDEPENDENT_USER2</UserId><Arn>arn:aws:iam::123456789012:user/team/alpha</Arn><CreateDate>2026-10-01T01:02:03Z</CreateDate></member>`
const listRoleZed = `<member><Path>/team/</Path><RoleName>Zed</RoleName><RoleId>INDEPENDENT_ROLE1</RoleId><Arn>arn:aws:iam::123456789012:role/team/Zed</Arn><CreateDate>2026-10-01T01:02:03Z</CreateDate><AssumeRolePolicyDocument>%7B%22policy-sentinel%22%3A%5B%5D%7D</AssumeRolePolicyDocument><MaxSessionDuration>3600</MaxSessionDuration><Description>Read &lt;team&gt; &amp; audit</Description></member>`
const listRoleAlpha = `<member><Path>/team/</Path><RoleName>alpha</RoleName><RoleId>INDEPENDENT_ROLE2</RoleId><Arn>arn:aws:iam::123456789012:role/team/alpha</Arn><CreateDate>2026-10-01T01:02:03Z</CreateDate><AssumeRolePolicyDocument>%7B%22policy-sentinel%22%3A%5B%5D%7D</AssumeRolePolicyDocument><MaxSessionDuration>43200</MaxSessionDuration></member>`

func listEnvelope(role bool, members, tail string) string {
	action, container := "ListUsers", "Users"
	if role {
		action, container = "ListRoles", "Roles"
	}
	return `<` + action + `Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><` + action + `Result><` + container + `>` + members + `</` + container + `>` + tail + `</` + action + `Result><ResponseMetadata><RequestId>0123456789abcdef0123456789abcdef</RequestId></ResponseMetadata></` + action + `Response>`
}

func listStart(csrf, prefix string) string {
	return url.Values{"csrf": {csrf}, "path_prefix": {prefix}}.Encode()
}

func listNext(csrf, handle string) string {
	return url.Values{"csrf": {csrf}, "page_handle": {handle}}.Encode()
}

func TestC04FirstListAndBlankForms(t *testing.T) {
	for _, role := range []bool{false, true} {
		path, members := "/iam/users", listUserZed+listUserAlpha
		if role {
			path, members = "/iam/roles", listRoleZed+listRoleAlpha
		}
		t.Run(path, func(t *testing.T) {
			f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
				return userReply(200, listEnvelope(role, members, `<IsTruncated>false</IsTruncated>`)), nil
			})
			c, csrf := signIn(t, f)
			record := f.s.lookup(browser("GET", "/", "", c), true)
			last := record.last
			f.clock.Add(int64(time.Minute))
			w := serve(f.s, browser("GET", path, "", c))
			if w.Code != 200 || calls.Load() != 0 || record.last != last || !strings.Contains(w.Body.String(), `name="path_prefix"`) {
				t.Fatalf("blank list form: status=%d calls=%d", w.Code, calls.Load())
			}
			w = serve(f.s, browser("POST", path, listStart(csrf, "/team/"), c))
			if role && (!strings.Contains(w.Body.String(), "Read &lt;team&gt; &amp; audit") || strings.Contains(w.Body.String(), "policy-sentinel")) {
				t.Fatal("role description escaping or trust discard failed")
			}
			if w.Code != 200 || calls.Load() != 1 || f.calls.Load() != 1 || !strings.Contains(w.Body.String(), "Zed</th>") || !strings.Contains(w.Body.String(), "alpha</th>") || !record.last.After(last) {
				t.Fatalf("literal mixed-case page: status=%d calls=%d", w.Code, calls.Load())
			}
		})
	}
}

func TestC04IndependentListWireAndOpaqueForwarding(t *testing.T) {
	data, err := os.ReadFile("testdata/iam-list-signing-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Action, Marker, Body, Signature string
		BodyHash                        string `json:"body_sha256"`
		CanonicalHash                   string `json:"canonical_sha256"`
	}
	if json.Unmarshal(data, &vectors) != nil || len(vectors) != 4 {
		t.Fatal("independent vectors missing")
	}
	for _, role := range []bool{false, true} {
		path, action, first, second, offset := "/iam/users", "ListUsers", listUserZed, listUserAlpha, 0
		if role {
			path, action, first, second, offset = "/iam/roles", "ListRoles", listRoleZed, listRoleAlpha, 2
		}
		t.Run(action, func(t *testing.T) {
			step := 0
			f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
				vector := vectors[offset+step]
				body, err := io.ReadAll(r.Body)
				literal := "Action=" + action + "&MaxItems=50&PathPrefix=%2Fteam%2B%25%3D%2F&Version=2010-05-08"
				if step == 1 {
					literal = "Action=" + action + "&Marker=+next%2B%25%3D+&MaxItems=50&PathPrefix=%2Fteam%2B%25%3D%2F&Version=2010-05-08"
				}
				expected := "AWS4-HMAC-SHA256 Credential=fixture-access-id/20261019/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=" + vector.Signature
				if err != nil || string(body) != literal || vector.Body != literal || vector.Action != action || len(vector.CanonicalHash) != 64 || r.Header.Get("Authorization") != expected || r.Header.Get("X-Amz-Content-Sha256") != vector.BodyHash || r.Header.Get("X-Amz-Date") != "20261019T040000Z" || r.Header.Get("X-Amz-Security-Token") != synthetic.Token || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Accept-Encoding") != "identity" {
					t.Error("literal request/full independent signature differs")
				}
				members, tail := first, `<IsTruncated>true</IsTruncated><Marker> next+%= </Marker>`
				if step == 1 {
					members, tail = second, `<IsTruncated>false</IsTruncated>`
				}
				step++
				return userReply(200, listEnvelope(role, strings.ReplaceAll(members, "/team/", "/team+%=/"), tail)), nil
			})
			c, csrf := signIn(t, f)
			w := serve(f.s, browser("POST", path, listStart(csrf, "/team+%=/"), c))
			handle := pageHandle(t, w)
			if strings.Contains(html.UnescapeString(w.Body.String()), " next+%= ") {
				t.Fatal("raw marker rendered")
			}
			w = serve(f.s, browser("POST", path+"/next", listNext(csrf, handle), c))
			if w.Code != 200 || calls.Load() != 2 || f.calls.Load() != 1 || strings.Contains(w.Body.String(), `name="page_handle"`) || !strings.Contains(w.Body.String(), "Page 2") {
				t.Fatalf("literal next failed %d/%d", w.Code, calls.Load())
			}
		})
	}
}

var handleInput = regexp.MustCompile(`name="page_handle" value="([A-Za-z0-9_-]{43})"`)

func pageHandle(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	m := handleInput.FindStringSubmatch(w.Body.String())
	if w.Code != 200 || len(m) != 2 {
		t.Fatalf("missing next handle: %d", w.Code)
	}
	return m[1]
}

func TestC04CompletePageValidation(t *testing.T) {
	for _, role := range []bool{false, true} {
		zed, alpha, name, id := listUserZed, listUserAlpha, "UserName", "UserId"
		if role {
			zed, alpha, name, id = listRoleZed, listRoleAlpha, "RoleName", "RoleId"
		}
		valid := listEnvelope(role, zed+alpha, `<IsTruncated>false</IsTruncated>`)
		for _, marker := range []string{" opaque+%= ", "\x7f\u0080", strings.Repeat("é", 160)} {
			p, err := parseList([]byte(listEnvelope(role, zed, `<IsTruncated>true</IsTruncated><Marker>`+marker+`</Marker>`)), requestID, account, role, "/", "", 200)
			if err != nil || p.marker != marker {
				t.Fatal("exact opaque marker boundary rejected")
			}
		}
		for _, source := range []string{valid, listEnvelope(role, "", `<IsTruncated>false</IsTruncated>`), listEnvelope(role, alpha, `<IsTruncated>false</IsTruncated>`)} {
			after := ""
			if strings.Contains(source, alpha) && !strings.Contains(source, zed) {
				after = "Zed"
			}
			if _, err := parseList([]byte(source), requestID, account, role, "/team", after, 200); err != nil {
				t.Fatalf("valid complete page rejected: %v", err)
			}
		}
		bad := map[string]string{
			"reverse":            listEnvelope(role, alpha+zed, `<IsTruncated>false</IsTruncated>`),
			"duplicate-casefold": listEnvelope(role, zed+strings.ReplaceAll(alpha, "alpha", "zed"), `<IsTruncated>false</IsTruncated>`),
			"duplicate-id":       strings.ReplaceAll(valid, "INDEPENDENT_"+strings.ToUpper(strings.TrimSuffix(id, "Id"))+"2", "INDEPENDENT_"+strings.ToUpper(strings.TrimSuffix(id, "Id"))+"1"),
			"final-member":       strings.Replace(valid, "<"+name+">alpha</"+name+">", "<"+name+">bad/name</"+name+">", 1),
			"foreign-account":    strings.Replace(valid, ":123456789012:", ":999999999999:", 1),
			"path":               strings.Replace(valid, "<Path>/team/</Path>", "<Path>/else/</Path>", 1),
			"unknown":            strings.Replace(valid, "</member>", "<Unknown>x</Unknown></member>", 1),
			"duplicate-field":    strings.Replace(valid, "</member>", "<Path>/team/</Path></member>", 1),
			"missing":            strings.Replace(valid, "<CreateDate>2026-10-01T01:02:03Z</CreateDate>", "", 1),
			"bad-created":        strings.Replace(valid, "2026-10-01T01:02:03Z", "2026-10-01T01:02:03+00:00", 1),
			"request-id":         strings.ReplaceAll(valid, requestID, strings.Repeat("a", 32)),
			"namespace":          strings.ReplaceAll(valid, iamNamespace, "https://foreign.example.test/"),
			"attribute":          strings.Replace(valid, "<member>", `<member other="x">`, 1),
			"boolean":            strings.Replace(valid, "false", "False", 1),
			"false-marker":       strings.Replace(valid, "</IsTruncated>", "</IsTruncated><Marker>x</Marker>", 1),
			"missing-marker":     strings.Replace(valid, "false", "true", 1),
			"empty-truncated":    listEnvelope(role, "", `<IsTruncated>true</IsTruncated><Marker>x</Marker>`),
			"large-marker":       listEnvelope(role, zed, `<IsTruncated>true</IsTruncated><Marker>`+strings.Repeat("é", 161)+`</Marker>`),
			"marker-codepoint":   listEnvelope(role, zed, `<IsTruncated>true</IsTruncated><Marker>Ā</Marker>`),
			"duplicate-marker":   listEnvelope(role, zed, `<IsTruncated>true</IsTruncated><Marker>x</Marker><Marker>y</Marker>`),
			"scalar-member":      strings.Replace(valid, "<IsTruncated>false</IsTruncated>", "<IsTruncated><member>false</member></IsTruncated>", 1),
			"container-text":     strings.Replace(valid, "<member>", "bad<member>", 1),
			"document":           valid + valid,
			"doctype":            "<!DOCTYPE x [<!ENTITY x 'bad'>]>" + valid,
			"declaration":        `<?xml version="1.0" encoding="ISO-8859-1"?>` + valid,
			"truncated":          valid[:len(valid)-1],
			"oversize":           valid + strings.Repeat(" ", 1<<20),
			"tokens":             strings.Replace(valid, "<member>", strings.Repeat("<!--x-->", 10001)+"<member>", 1),
			"depth":              strings.Replace(valid, "<member>", strings.Repeat("<nested>", 17)+"<member>", 1),
		}
		if role {
			bad["last-trust"] = strings.ReplaceAll(valid, "%7B%22policy-sentinel%22%3A%5B%5D%7D", "not-json")
			bad["last-duration"] = strings.Replace(valid, "43200", "43201", 1)
		}
		for label, source := range bad {
			t.Run(fmt.Sprintf("role=%t/%s", role, label), func(t *testing.T) {
				p, err := parseList([]byte(source), requestID, account, role, "/team/", "", 200)
				if err == nil || !reflect.DeepEqual(p, listPage{}) {
					t.Fatalf("invalid complete page accepted/partially projected: %v", err)
				}
			})
		}
		if _, err := parseList([]byte(listEnvelope(role, zed, `<IsTruncated>false</IsTruncated>`)), requestID, account, role, "/", "alpha", 200); err == nil {
			t.Fatal("earlier next boundary accepted")
		}
		many := ""
		for i := 0; i < 50; i++ {
			row := strings.ReplaceAll(zed, "Zed", fmt.Sprintf("Name%02d", i))
			row = strings.ReplaceAll(row, "INDEPENDENT_"+strings.ToUpper(strings.TrimSuffix(id, "Id"))+"1", fmt.Sprintf("INDEPENDENT_ROW%03d", i))
			many += row
		}
		if _, err := parseList([]byte(listEnvelope(role, many, `<IsTruncated>false</IsTruncated>`)), requestID, account, role, "/", "", 200); err != nil {
			t.Fatalf("50 rows rejected: %v", err)
		}
		if p, err := parseList([]byte(listEnvelope(role, many+alpha, `<IsTruncated>false</IsTruncated>`)), requestID, account, role, "/", "", 200); err == nil || !reflect.DeepEqual(p, listPage{}) {
			t.Fatal("51 rows accepted")
		}
	}
}

func TestC04AdmissionNoDispatch(t *testing.T) {
	for _, path := range []string{"/iam/users", "/iam/roles"} {
		for _, kind := range []string{"empty", "space", "DEL", "unicode", "long", "no-slash", "csrf", "origin", "session", "extra", "duplicate", "query", "method", "encoding", "percent", "next-get", "unknown-next", "raw-marker", "filter-override"} {
			t.Run(path+kind, func(t *testing.T) {
				f, calls := roleFixture(t, nil)
				c, csrf := signIn(t, f)
				r := browser("POST", path, listStart(csrf, "/"), c)
				prefix := ""
				switch kind {
				case "empty":
					prefix = ""
				case "space":
					prefix = "/ space"
				case "DEL":
					prefix = "/\x7f"
				case "unicode":
					prefix = "/é"
				case "long":
					prefix = "/" + strings.Repeat("x", 512)
				case "no-slash":
					prefix = "team"
				case "csrf":
					r = browser("POST", path, listStart("wrong", "/"), c)
				case "origin":
					r.Header.Del("Origin")
				case "session":
					r.Header.Del("Cookie")
				case "extra":
					r = browser("POST", path, listStart(csrf, "/")+"&action=ListRoles", c)
				case "duplicate":
					r = browser("POST", path, listStart(csrf, "/")+"&path_prefix=/other", c)
				case "query":
					r = browser("POST", path+"?x=y", listStart(csrf, "/"), c)
				case "method":
					r.Method = "DELETE"
				case "encoding":
					r.Header.Set("Content-Encoding", "gzip")
				case "percent":
					r = browser("POST", path, "csrf="+csrf+"&path_prefix=%GG", c)
				case "next-get":
					r = browser("GET", path+"/next", "", c)
				case "unknown-next":
					r = browser("POST", path+"/next", listNext(csrf, strings.Repeat("A", 43)), c)
				case "raw-marker":
					r = browser("POST", path+"/next", "csrf="+csrf+"&marker=opaque", c)
				case "filter-override":
					r = browser("POST", path+"/next", listNext(csrf, strings.Repeat("A", 43))+"&path_prefix=/other", c)
				}
				if kind == "empty" || kind == "space" || kind == "DEL" || kind == "unicode" || kind == "long" || kind == "no-slash" {
					r = browser("POST", path, listStart(csrf, prefix), c)
				}
				w := serve(f.s, r)
				if w.Code == 200 || calls.Load() != 0 {
					t.Fatalf("bad input dispatched %d/%d", w.Code, calls.Load())
				}
			})
		}
	}
	for _, prefix := range []string{"/", "/" + strings.Repeat("x", 511), "/team+%=/"} {
		if !listPrefix(prefix) {
			t.Fatal("valid prefix rejected")
		}
	}
}

func TestC04OriginalCursorLifecycleAndCapacity(t *testing.T) {
	var failure atomic.Bool
	var markerCount atomic.Int32
	f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
		data, _ := io.ReadAll(r.Body)
		q, _ := url.ParseQuery(string(data))
		role := q.Get("Action") == "ListRoles"
		member := listUserZed
		if role {
			member = listRoleZed
		}
		if q.Get("Marker") != "" {
			member = listUserAlpha
			if role {
				member = listRoleAlpha
			}
		}
		if failure.Load() {
			return userReply(503, userErrorXML("ServiceUnavailable")), nil
		}
		return userReply(200, listEnvelope(role, member, fmt.Sprintf(`<IsTruncated>true</IsTruncated><Marker>cursor-%d</Marker>`, markerCount.Add(1)))), nil
	})
	c, csrf := signIn(t, f)
	record := f.s.lookup(browser("GET", "/", "", c), true)
	start := func(path string) string {
		return pageHandle(t, serve(f.s, browser("POST", path, listStart(csrf, "/"), c)))
	}
	userHandle := start("/iam/users")
	roleHandle := start("/iam/roles")
	before := calls.Load()
	c2, csrf2 := signIn(t, f)
	for _, r := range []*http.Request{browser("POST", "/iam/roles/next", listNext(csrf, userHandle), c), browser("POST", "/iam/users/next", listNext(csrf2, userHandle), c2), browser("POST", "/iam/users/next", listNext(csrf, userHandle)+"&path_prefix=/else", c)} {
		if w := serve(f.s, r); w.Code == 200 {
			t.Fatal("cross-bound cursor accepted")
		}
	}
	if calls.Load() != before {
		t.Fatal("cross-bound input dispatched")
	}
	// Both first and next refuse before mutation when global or same-session busy.
	for _, busy := range []bool{false, true} {
		if busy {
			record.mu.Lock()
			record.busy = true
			record.mu.Unlock()
		} else {
			for i := 0; i < cap(f.s.outbound); i++ {
				f.s.outbound <- struct{}{}
			}
		}
		for _, r := range []*http.Request{browser("POST", "/iam/users", listStart(csrf, "/"), c), browser("POST", "/iam/users/next", listNext(csrf, userHandle), c)} {
			if w := serve(f.s, r); w.Code != 503 {
				t.Fatal("capacity did not refuse")
			}
		}
		if busy {
			record.mu.Lock()
			record.busy = false
			record.mu.Unlock()
		} else {
			for i := 0; i < cap(f.s.outbound); i++ {
				<-f.s.outbound
			}
		}
		if _, ok := record.cursors[userHandle]; !ok || calls.Load() != before {
			t.Fatal("capacity consumed cursor")
		}
	}
	newUser := start("/iam/users")
	if _, ok := record.cursors[roleHandle]; !ok {
		t.Fatal("start invalidated other operation")
	}
	if w := serve(f.s, browser("POST", "/iam/users/next", listNext(csrf, userHandle), c)); w.Code != 400 {
		t.Fatal("old chain survived fresh start")
	}
	failure.Store(true)
	if w := serve(f.s, browser("POST", "/iam/users/next", listNext(csrf, newUser), c)); w.Code != 503 {
		t.Fatal("next failure unreported")
	}
	after := calls.Load()
	if w := serve(f.s, browser("POST", "/iam/users/next", listNext(csrf, newUser), c)); w.Code != 400 || calls.Load() != after {
		t.Fatal("failed next revived consumed cursor")
	}
	serve(f.s, browser("POST", "/logout", url.Values{"csrf": {csrf}}.Encode(), c))
	if len(record.cursors) != 0 {
		t.Fatal("logout retained cursor")
	}
}

func TestC04CycleAndPageLimit(t *testing.T) {
	for _, cycle := range []bool{false, true} {
		f, calls := roleFixture(t, nil)
		step := 0
		f.s.iam.client.Transport = heldTransport(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			step++
			marker := fmt.Sprintf("opaque-%d", step)
			if cycle && step == 2 {
				marker = "opaque-1"
			}
			member := strings.ReplaceAll(listUserZed, "Zed", fmt.Sprintf("User%02d", step))
			return userReply(200, listEnvelope(false, member, `<IsTruncated>true</IsTruncated><Marker>`+marker+`</Marker>`)), nil
		})
		c, csrf := signIn(t, f)
		w := serve(f.s, browser("POST", "/iam/users", listStart(csrf, "/"), c))
		end := 64
		if cycle {
			end = 2
		}
		for i := 2; i <= end; i++ {
			handle := pageHandle(t, w)
			w = serve(f.s, browser("POST", "/iam/users/next", listNext(csrf, handle), c))
		}
		record := f.s.lookup(browser("GET", "/", "", c), true)
		if cycle {
			if w.Code != 503 || strings.Contains(w.Body.String(), "User02</th>") {
				t.Fatal("cycle rendered stale/partial success")
			}
		} else if w.Code != 200 || !strings.Contains(w.Body.String(), "Page 64") || !strings.Contains(w.Body.String(), "not a complete inventory") || strings.Contains(w.Body.String(), `name="page_handle"`) {
			t.Fatal("64-page boundary missing")
		}
		if len(record.cursors) != 0 || calls.Load() != int32(end) {
			t.Fatal("cursor survived terminal boundary")
		}
	}
}

func TestC04SameTokenContendersAndSharedBusy(t *testing.T) {
	for _, role := range []bool{false, true} {
		path, member := "/iam/users", listUserZed
		if role {
			path, member = "/iam/roles", listRoleZed
		}
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
			data, _ := io.ReadAll(r.Body)
			q, _ := url.ParseQuery(string(data))
			if q.Get("Marker") != "" {
				close(entered)
				<-release
				return userReply(200, listEnvelope(role, strings.ReplaceAll(member, "Zed", "alpha"), `<IsTruncated>false</IsTruncated>`)), nil
			}
			return userReply(200, listEnvelope(role, member, `<IsTruncated>true</IsTruncated><Marker>opaque</Marker>`)), nil
		})
		t.Cleanup(func() { once.Do(func() { close(release) }) })
		c, csrf := signIn(t, f)
		handle := pageHandle(t, serve(f.s, browser("POST", path, listStart(csrf, "/"), c)))
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- serve(f.s, browser("POST", path+"/next", listNext(csrf, handle), c)) }()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("held next not entered")
		}
		for _, r := range []*http.Request{browser("POST", path+"/next", listNext(csrf, handle), c), browser("POST", path, listStart(csrf, "/"), c), browser("GET", "/", "", c), browser("POST", "/iam/user", url.Values{"csrf": {csrf}, "user_name": {"Reader"}}.Encode(), c), browser("POST", "/iam/role", roleLookupBody(csrf, "Reader"), c)} {
			if w := serve(f.s, r); w.Code == 200 {
				t.Fatal("busy request accepted")
			}
		}
		if calls.Load() != 2 || f.calls.Load() != 1 {
			t.Fatal("concurrent contender dispatched")
		}
		once.Do(func() { close(release) })
		select {
		case w := <-done:
			if w.Code != 200 {
				t.Fatal("original next failed")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("held next did not finish")
		}
		if w := serve(f.s, browser("POST", path+"/next", listNext(csrf, handle), c)); w.Code != 400 || calls.Load() != 2 {
			t.Fatal("same-token replay dispatched")
		}
	}
}

func TestC04HeldListLifecycleCuts(t *testing.T) {
	for _, role := range []bool{false, true} {
		for _, cut := range []string{"logout", "idle", "absolute", "clock", "close", "generation"} {
			t.Run(fmt.Sprintf("%t/%s", role, cut), func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				path, member := "/iam/users", listUserZed
				if role {
					path, member = "/iam/roles", listRoleZed
				}
				f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
					close(entered)
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-release:
						return userReply(200, listEnvelope(role, member, `<IsTruncated>true</IsTruncated><Marker>opaque</Marker>`)), nil
					}
				})
				t.Cleanup(func() { once.Do(func() { close(release) }) })
				c, csrf := signIn(t, f)
				record := f.s.lookup(browser("GET", "/", "", c), true)
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- serve(f.s, browser("POST", path, listStart(csrf, "/"), c)) }()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("held list not entered")
				}
				switch cut {
				case "logout":
					serve(f.s, browser("POST", "/logout", url.Values{"csrf": {csrf}}.Encode(), c))
				case "idle":
					f.clock.Add(int64(idleLimit))
				case "absolute":
					f.clock.Add(int64(absoluteLimit))
				case "clock":
					f.clock.Add(-int64(time.Second))
				case "close":
					f.s.Close()
				case "generation":
					record.mu.Lock()
					record.generation++
					record.mu.Unlock()
				}
				once.Do(func() { close(release) })
				select {
				case w := <-done:
					if w.Code != 401 || strings.Contains(w.Body.String(), "Zed") || !record.revoked || len(record.cursors) != 0 {
						t.Fatal("cut response/cursor survived")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("cut did not finish")
				}
				if calls.Load() != 1 {
					t.Fatal("cut retried")
				}
			})
		}
	}
}

func TestC04FailureEmptyEscapingAndUndeliveredHandles(t *testing.T) {
	for _, role := range []bool{false, true} {
		path, member := "/iam/users", listUserZed
		if role {
			path, member = "/iam/roles", listRoleZed
		}
		for _, kind := range []string{"empty", "denied", "auth", "account", "invalid", "wire-type", "network", "write", "short", "overflow"} {
			t.Run(fmt.Sprintf("%t/%s", role, kind), func(t *testing.T) {
				f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
					switch kind {
					case "empty":
						return userReply(200, listEnvelope(role, "", `<IsTruncated>false</IsTruncated>`)), nil
					case "denied":
						return userReply(403, userErrorXML("AccessDenied")), nil
					case "auth":
						return userReply(403, userErrorXML("ExpiredTokenException")), nil
					case "account":
						return userReply(200, strings.ReplaceAll(listEnvelope(role, member, `<IsTruncated>false</IsTruncated>`), ":123456789012:", ":999999999999:")), nil
					case "invalid":
						return userReply(200, listEnvelope(role, member+member, `<IsTruncated>false</IsTruncated>`)), nil
					case "network":
						return nil, errors.New("raw-error-sentinel")
					}
					if kind == "overflow" {
						// Valid public metadata can escape beyond the HTML ceiling.
						rows := ""
						for i := 0; i < 50; i++ {
							row := strings.ReplaceAll(member, "Zed", fmt.Sprintf("Name%02d", i))
							row = strings.ReplaceAll(row, "/team/", "/"+strings.Repeat(`"`, 510)+"/")
							row = strings.ReplaceAll(row, "INDEPENDENT_USER1", fmt.Sprintf("INDEPENDENT_ROW%03d", i))
							row = strings.ReplaceAll(row, "INDEPENDENT_ROLE1", fmt.Sprintf("INDEPENDENT_ROW%03d", i))
							rows += row
						}
						member = rows
						if _, err := parseList([]byte(listEnvelope(role, member, `<IsTruncated>true</IsTruncated><Marker>raw-marker-sentinel</Marker>`)), requestID, account, role, "/", "", 200); err != nil {
							t.Error("overflow fixture must be a valid complete public page")
						}
					}
					resp := userReply(200, listEnvelope(role, member, `<IsTruncated>true</IsTruncated><Marker>raw-marker-sentinel</Marker>`))
					if kind == "wire-type" {
						resp.Header.Set("Content-Type", "application/json")
					}
					return resp, nil
				})
				c, csrf := signIn(t, f)
				record := f.s.lookup(browser("GET", "/", "", c), true)
				last := record.last
				f.clock.Add(int64(time.Minute))
				w := httptest.NewRecorder()
				var writer http.ResponseWriter = w
				if kind == "write" || kind == "short" {
					writer = listBadWriter{ResponseWriter: w, short: kind == "short"}
				}
				f.s.ServeHTTP(writer, browser("POST", path, listStart(csrf, "/"), c))
				expected := 503
				switch kind {
				case "empty", "write", "short":
					expected = 200
				case "denied":
					expected = 403
				case "auth", "account":
					expected = 401
				}
				if w.Code != expected || calls.Load() != 1 {
					t.Fatalf("failure semantics %d/%d wanted %d", w.Code, calls.Load(), expected)
				}
				if len(record.cursors) != 0 {
					t.Fatal("failure/undelivered handle retained")
				}
				if kind == "overflow" && (strings.Contains(w.Body.String(), "Name00") || strings.Contains(w.Body.String(), `name="page_handle"`)) {
					t.Fatal("overflow published a row or undelivered Next handle")
				}
				if (kind == "auth" || kind == "account") != record.revoked {
					t.Fatal("incorrect identity retention")
				}
				if kind != "empty" && kind != "write" && kind != "short" && kind != "overflow" && record.last != last {
					t.Fatal("failed read renewed activity")
				}
				if kind == "empty" && (!strings.Contains(w.Body.String(), "on this page") || !strings.Contains(w.Body.String(), "Read at")) {
					t.Fatal("empty state missing")
				}
				for _, forbidden := range []string{"policy-sentinel", "raw-marker-sentinel", "raw-error-sentinel", synthetic.AccessKey, synthetic.Secret, synthetic.Token} {
					if strings.Contains(html.UnescapeString(w.Body.String()), forbidden) {
						t.Fatal("sensitive output")
					}
				}
			})
		}
	}
}

type listBadWriter struct {
	http.ResponseWriter
	short bool
}

func (w listBadWriter) Write(p []byte) (int, error) {
	if w.short {
		return len(p) - 1, nil
	}
	return 0, io.ErrClosedPipe
}

func FuzzUserListEnvelope(f *testing.F) {
	f.Add([]byte(listEnvelope(false, listUserZed, `<IsTruncated>true</IsTruncated><Marker>opaque+%</Marker>`)))
	f.Add([]byte(listEnvelope(false, "", `<IsTruncated>false</IsTruncated>`)))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parseList(b, requestID, account, false, "/", "", 200)
		if err != nil && !reflect.DeepEqual(p, listPage{}) {
			t.Fatal("partial failed page")
		}
	})
}
func FuzzRoleListEnvelope(f *testing.F) {
	f.Add([]byte(listEnvelope(true, listRoleZed, `<IsTruncated>false</IsTruncated>`)))
	f.Add([]byte(listEnvelope(true, "", `<IsTruncated>false</IsTruncated>`)))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parseList(b, requestID, account, true, "/", "", 200)
		if err != nil && !reflect.DeepEqual(p, listPage{}) {
			t.Fatal("partial failed page")
		}
	})
}

func TestC04ReverseSharedAdmissionPreservesCursor(t *testing.T) {
	for _, surface := range []string{"identity", "user", "role"} {
		t.Run(surface, func(t *testing.T) {
			f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
				return userReply(200, listEnvelope(false, listUserZed, `<IsTruncated>true</IsTruncated><Marker>opaque</Marker>`)), nil
			})
			c, csrf := signIn(t, f)
			handle := pageHandle(t, serve(f.s, browser("POST", "/iam/users", listStart(csrf, "/"), c)))
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			transport := heldTransport(func(r *http.Request) (*http.Response, error) {
				close(entered)
				<-release
				body := goodXML
				if surface == "user" {
					body = goodUserXML
				}
				if surface == "role" {
					body = goodRoleXML
				}
				return userReply(200, body), nil
			})
			r := browser("GET", "/", "", c)
			if surface == "identity" {
				f.s.api.client.Transport = transport
			} else {
				f.s.iam.client.Transport = transport
				if surface == "user" {
					r = browser("POST", "/iam/user", url.Values{"csrf": {csrf}, "user_name": {"Reader"}}.Encode(), c)
				} else {
					r = browser("POST", "/iam/role", roleLookupBody(csrf, "Reader"), c)
				}
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- serve(f.s, r) }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("existing read not entered")
			}
			for _, request := range []*http.Request{browser("POST", "/iam/users", listStart(csrf, "/"), c), browser("POST", "/iam/users/next", listNext(csrf, handle), c)} {
				if w := serve(f.s, request); w.Code != 503 {
					t.Fatal("list bypassed shared busy")
				}
			}
			record := f.s.lookup(browser("GET", "/", "", c), true)
			record.mu.Lock()
			_, found := record.cursors[handle]
			record.mu.Unlock()
			if !found || calls.Load() != 1 {
				t.Fatal("busy list consumed/dispatched")
			}
			once.Do(func() { close(release) })
			select {
			case w := <-done:
				if w.Code != 200 {
					t.Fatal("original read failed")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("original read did not finish")
			}
		})
	}
}

func TestC04GetTargetCorrelationPrecedesForeignAccount(t *testing.T) {
	for _, role := range []bool{false, true} {
		for _, wrong := range []bool{false, true} {
			t.Run(fmt.Sprintf("%t/%t", role, wrong), func(t *testing.T) {
				source, path, field := goodUserXML, "/iam/user", "user_name"
				if role {
					source, path, field = goodRoleXML, "/iam/role", "role_name"
				}
				source = strings.ReplaceAll(source, ":123456789012:", ":999999999999:")
				if wrong {
					source = strings.ReplaceAll(source, "Reader", "Other")
				}
				f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) { return userReply(200, source), nil })
				c, csrf := signIn(t, f)
				record := f.s.lookup(browser("GET", "/", "", c), true)
				w := serve(f.s, browser("POST", path, url.Values{"csrf": {csrf}, field: {"Reader"}}.Encode(), c))
				want := 401
				if wrong {
					want = 503
				}
				if w.Code != want || record.revoked == wrong || calls.Load() != 1 {
					t.Fatalf("Get target classification changed %d revoked=%t", w.Code, record.revoked)
				}
			})
		}
	}
}

func TestC04CursorStorageBoundDoesNotEvict(t *testing.T) {
	f, _ := roleFixture(t, func(r *http.Request) (*http.Response, error) {
		return userReply(200, listEnvelope(false, listUserZed, `<IsTruncated>true</IsTruncated><Marker>opaque</Marker>`)), nil
	})
	c, csrf := signIn(t, f)
	record := f.s.lookup(browser("GET", "/", "", c), true)
	record.mu.Lock()
	record.cursors = map[string]listCursor{}
	for i := 0; i < maxListHandles; i++ {
		record.cursors[fmt.Sprintf("other-%d", i)] = listCursor{role: true, marker: "other"}
	}
	record.mu.Unlock()
	w := serve(f.s, browser("POST", "/iam/users", listStart(csrf, "/"), c))
	if w.Code != 503 || len(record.cursors) != maxListHandles || strings.Contains(w.Body.String(), "Zed</th>") {
		t.Fatal("cursor limit evicted unrelated state or rendered partial success")
	}
}
