// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestC0QueryNamespaceAttributesAreUniquePerElement(t *testing.T) {
	type profile struct {
		name, body, namespace string
		want                  error
		decode                func([]byte) error
	}
	profiles := []profile{{"identity", goodXML, stsNamespace, nil, func(body []byte) error {
		_, err := parseIdentity(body, requestID, account)
		return err
	}}}
	for _, status := range []int{200, 403} {
		label, userBody, roleBody, want := "success", goodUserXML, goodRoleXML, error(nil)
		if status != 200 {
			label, userBody, roleBody, want = "denied", userErrorXML("AccessDenied"), userErrorXML("AccessDenied"), errIAMDenied
		}
		profiles = append(profiles,
			profile{"user-" + label, userBody, iamNamespace, want, func(body []byte) error {
				_, err := parseUser(body, requestID, account, "Reader", status)
				return err
			}},
			profile{"role-" + label, roleBody, iamNamespace, want, func(body []byte) error {
				_, err := parseRole(body, requestID, account, "Reader", status)
				return err
			}})
		for _, role := range []bool{false, true} {
			kind, row := "users", listUserZed
			if role {
				kind, row = "roles", listRoleZed
			}
			body := listEnvelope(role, row, `<IsTruncated>false</IsTruncated>`)
			if status != 200 {
				body = userErrorXML("AccessDenied")
			}
			profiles = append(profiles, profile{kind + "-" + label, body, iamNamespace, want, func(body []byte) error {
				_, err := parseList(body, requestID, account, role, "/team/", "", status)
				return err
			}})
		}
	}
	// Fixture roots carry their namespace; their first child has no attributes.
	firstChild := regexp.MustCompile(`<([A-Za-z][A-Za-z0-9]*)>`)
	for _, p := range profiles {
		declaration := `xmlns="` + p.namespace + `"`
		alias := `xmlns:p="` + p.namespace + `"`
		unicodeAlias := `xmlns:é="` + p.namespace + `"`
		for _, tc := range []struct {
			name, rootExtra, childExtra string
			valid                       bool
		}{
			{"original", "", "", true},
			{"duplicate-default", declaration, "", false},
			{"duplicate-alias", alias + " " + alias, "", false},
			{"distinct-aliases", alias + ` xmlns:q="` + p.namespace + `"`, "", true},
			{"case-distinct-aliases", alias + ` xmlns:P="` + p.namespace + `"`, "", true},
			{"nested-duplicate-default", "", declaration + " " + declaration, false},
			{"nested-duplicate-alias", "", alias + " " + alias, false},
			{"nested-default-redeclaration", "", declaration, true},
			{"nested-alias-redeclaration", alias, alias, true},
			{"unicode-alias", unicodeAlias, "", true},
			{"duplicate-unicode-alias", unicodeAlias + " " + unicodeAlias, "", false},
		} {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				body := p.body
				if tc.childExtra != "" {
					location := firstChild.FindStringSubmatchIndex(body)
					if location == nil {
						t.Fatal("fixture lacks an unadorned first child")
					}
					end := location[1] - 1
					body = body[:end] + " " + tc.childExtra + body[end:]
				}
				if tc.rootExtra != "" {
					body = strings.Replace(body, declaration, declaration+" "+tc.rootExtra, 1)
				}
				err := p.decode([]byte(body))
				if tc.valid {
					if !errors.Is(err, p.want) {
						t.Fatalf("valid namespace aliases/redeclaration changed outcome: %v", err)
					}
				} else {
					want := errIAMUnavailable
					if p.namespace == stsNamespace {
						want = errIdentity
					}
					if !errors.Is(err, want) {
						t.Fatalf("repeated namespace attribute reached projection/error classification: %v", err)
					}
				}
			})
		}
	}
}
