// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Extract the actual returned controls instead of rebuilding a lookup request.
var rowForms = regexp.MustCompile(`<form class="row-lookup" method="post" action="(/iam/(?:user|role))">(.*?)</form>`)
var rowControls = regexp.MustCompile(`<input type="hidden" name="([a-z_]+)" value="([^"]*)">`)

func rowLookupForm(t *testing.T, body, route, field, name, csrf string) url.Values {
	t.Helper()
	forms := rowForms.FindAllStringSubmatch(body, -1)
	if len(forms) != 2 {
		t.Fatalf("expected two explicit row forms, got %d", len(forms))
	}
	var selected url.Values
	for i, form := range forms {
		if form[1] != route {
			t.Fatal("row selected a different operation")
		}
		values := url.Values{}
		for _, control := range rowControls.FindAllStringSubmatch(form[2], -1) {
			values.Add(control[1], html.UnescapeString(control[2]))
		}
		if len(values) != 2 || len(values["csrf"]) != 1 || values.Get("csrf") != csrf || len(values[field]) != 1 {
			t.Fatal("row has missing, extra or duplicate controls")
		}
		if values.Get(field) != []string{"Zed", name}[i] {
			t.Fatal("row form selected a different displayed resource")
		}
		if !strings.Contains(html.UnescapeString(form[2]), ">Read "+strings.TrimPrefix(route, "/iam/")+" "+values.Get(field)+" metadata</button>") {
			t.Fatal("visible button does not identify its resource and read")
		}
		if values.Get(field) == name {
			selected = values
		}
	}
	if selected == nil {
		t.Fatal("selected name was not preserved in the actual row form")
	}
	return selected
}

func TestC05RowLookupUsesFreshAuthorizationAndPreservesCursor(t *testing.T) {
	for _, role := range []bool{false, true} {
		kind, rows, detail := "user", listUserZed+listUserAlpha, goodUserXML
		if role {
			kind, rows, detail = "role", listRoleZed+listRoleAlpha, goodRoleXML
		}
		const name = "alpha+_,=.@-"
		rows = strings.ReplaceAll(rows, "alpha", name)
		detail = strings.ReplaceAll(strings.ReplaceAll(detail, "Reader", name), "/team/", "/current/")
		for _, outcome := range []string{"success", "denied", "missing", "unavailable", "csrf", "invalid-name"} {
			t.Run(kind+"/"+outcome, func(t *testing.T) {
				step := 0
				lookupRoute, listRoute := "/iam/"+kind, "/iam/"+kind+"s"
				listAction, getAction, wireField := "ListUsers", "GetUser", "UserName"
				if role {
					listAction, getAction, wireField = "ListRoles", "GetRole", "RoleName"
				}
				f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Fatal(err)
					}
					step++
					if step == 1 {
						if string(body) != "Action="+listAction+"&MaxItems=50&PathPrefix=%2Fteam%2F&Version=2010-05-08" {
							t.Fatal("first list request changed")
						}
						return userReply(200, listEnvelope(role, rows, `<IsTruncated>true</IsTruncated><Marker>cursor-private-sentinel</Marker>`)), nil
					}
					if strings.Contains(string(body), "Action="+getAction+"&") {
						literal := "Action=" + getAction + "&" + wireField + "=alpha%2B_%2C%3D.%40-&Version=2010-05-08"
						if string(body) != literal || step != 2 {
							t.Fatal("selected name bytes or explicit read count changed")
						}
						switch outcome {
						case "denied":
							return userReply(403, userErrorXML("AccessDenied")), nil
						case "missing":
							return userReply(404, userErrorXML("NoSuchEntity")), nil
						case "unavailable":
							return userReply(200, "<broken>"), nil
						default:
							return userReply(200, detail), nil
						}
					}
					if string(body) != "Action="+listAction+"&Marker=cursor-private-sentinel&MaxItems=50&PathPrefix=%2Fteam%2F&Version=2010-05-08" {
						t.Fatal("detail consumed or changed original list cursor")
					}
					return userReply(200, listEnvelope(role, "", `<IsTruncated>false</IsTruncated>`)), nil
				})
				c, token := signIn(t, f)
				w := serve(f.s, browser("POST", listRoute, listStart(token, "/team/"), c))
				handle := pageHandle(t, w)
				values := rowLookupForm(t, w.Body.String(), lookupRoute, kind+"_name", name, token)
				if calls.Load() != 1 || f.calls.Load() != 1 {
					t.Fatal("rendering row forms prefetched metadata or identity")
				}
				for _, forbidden := range []string{"cursor-private-sentinel", "policy-sentinel", synthetic.AccessKey, synthetic.Secret, synthetic.Token} {
					if strings.Contains(html.UnescapeString(w.Body.String()), forbidden) {
						t.Fatal("private material entered row forms")
					}
				}
				record := f.s.lookup(browser("GET", "/", "", c), true)
				original := record.cursors[handle]
				wantStatus, wantCalls := 200, int32(2)
				switch outcome {
				case "denied":
					wantStatus = 403
				case "missing":
					wantStatus = 404
				case "unavailable":
					wantStatus = 503
				case "csrf":
					values.Set("csrf", "!"+token[1:])
					wantStatus, wantCalls = 403, 1
				case "invalid-name":
					values.Set(kind+"_name", "bad/name")
					wantStatus, wantCalls = 400, 1
				}
				w = serve(f.s, browser("POST", lookupRoute, values.Encode(), c))
				if w.Code != wantStatus || calls.Load() != wantCalls || f.calls.Load() != 1 {
					t.Fatalf("row read status/calls: %d/%d/%d", w.Code, calls.Load(), f.calls.Load())
				}
				if outcome == "success" {
					if !strings.Contains(w.Body.String(), "/current/") || !strings.Contains(w.Body.String(), "Read at") {
						t.Fatal("lookup substituted cached list metadata")
					}
				} else if strings.Contains(w.Body.String(), "/team/") || strings.Contains(w.Body.String(), "Read at") || strings.Contains(w.Body.String(), "raw-error-sentinel") {
					t.Fatal("failed detail reused list metadata or raw error")
				}
				if !reflect.DeepEqual(record.cursors[handle], original) || len(record.cursors) != 1 {
					t.Fatal("row read mutated pending list state")
				}
				w = serve(f.s, browser("POST", listRoute+"/next", listNext(token, handle), c))
				if w.Code != 200 || calls.Load() != wantCalls+1 {
					t.Fatal("original pending next handle no longer usable")
				}
				w = serve(f.s, browser("POST", listRoute+"/next", listNext(token, handle), c))
				if w.Code != 400 || calls.Load() != wantCalls+1 {
					t.Fatal("cursor replay admitted after detail then next")
				}
			})
		}
	}
}

func TestC05RowFormsRemainWithinPageLimit(t *testing.T) {
	for _, role := range []bool{false, true} {
		f, _ := roleFixture(t, nil)
		p := page{CSRF: strings.Repeat("c", 43), Identity: Identity{Account: account}, List: &listView{Role: role, Read: true}}
		for i := 0; i < 50; i++ {
			name := fmt.Sprintf("Name%058d", i)
			path := "/" + strings.Repeat("p", 510) + "/"
			if role {
				description := strings.Repeat("é", 1000)
				p.List.Roles = append(p.List.Roles, Role{Name: name, ID: strings.Repeat("I", 128), ARN: "arn:aws:iam::" + account + ":role" + path + name, Path: path, Created: "2026-10-01T01:02:03Z", MaxSessionDuration: 43200, Description: &description})
			} else {
				p.List.Users = append(p.List.Users, User{Name: name, ID: strings.Repeat("I", 128), ARN: "arn:aws:iam::" + account + ":user" + path + name, Path: path, Created: "2026-10-01T01:02:03Z"})
			}
		}
		// Exercise the real bounded renderer with fifty large metadata rows.
		w := httptest.NewRecorder()
		if !f.s.render(w, 200, p) || w.Code != 200 || w.Body.Len() > 256<<10 || len(rowForms.FindAllString(w.Body.String(), -1)) != 50 {
			t.Fatalf("fifty row forms exceed the unchanged render limit: role=%t bytes=%d", role, w.Body.Len())
		}
	}
}
