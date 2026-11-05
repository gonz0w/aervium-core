// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Role contains only admitted metadata. The required wire trust document is
// validated and discarded before construction, never projected or cached.
type Role struct {
	Name, ID, ARN, Path, Created string
	MaxSessionDuration           int
	Description                  *string
}

func (c *iamClient) readRole(ctx context.Context, credentials Credentials, name string, now time.Time) (Role, error) {
	if !credentials.valid() || !returnedUserNamePattern.MatchString(name) {
		return Role{}, errIAMUnavailable
	}
	body, requestID, status, err := c.query(ctx, credentials, "GetRole", url.Values{"RoleName": {name}}, now)
	if err != nil {
		return Role{}, err
	}
	return parseRole(body, requestID, c.account, name, status)
}

func parseRole(body []byte, requestID, account, requested string, status int) (Role, error) {
	var empty Role
	if !requestIDPattern.MatchString(requestID) || !accountPattern.MatchString(account) || !returnedUserNamePattern.MatchString(requested) {
		return empty, errIAMUnavailable
	}
	root, err := parseQueryXML(body, iamNamespace)
	if err != nil {
		return empty, errIAMUnavailable
	}
	if status != http.StatusOK {
		return empty, parseIAMError(root, body, requestID, status)
	}
	if root.name != "GetRoleResponse" || !shape(root, "GetRoleResult", "ResponseMetadata") ||
		!shape(root.children["GetRoleResult"], "Role") || !shape(root.children["ResponseMetadata"], "RequestId") {
		return empty, errIAMUnavailable
	}
	id, ok := queryLeaf(root.children["ResponseMetadata"].children["RequestId"], 32)
	r := root.children["GetRoleResult"].children["Role"]
	if !ok || id != requestID {
		return empty, errIAMUnavailable
	}
	name, valid := queryLeaf(r.children["RoleName"], 64)
	if !valid || !returnedUserNamePattern.MatchString(name) || !strings.EqualFold(requested, name) {
		return empty, errIAMUnavailable
	}
	return projectRole(r, account)
}

func projectRole(r *xmlNode, account string) (Role, error) {
	var empty Role
	if r == nil {
		return empty, errIAMUnavailable
	}
	fields := []string{"Path", "RoleName", "RoleId", "Arn", "CreateDate", "AssumeRolePolicyDocument", "MaxSessionDuration"}
	if r.children["Description"] != nil {
		fields = append(fields, "Description")
	}
	if !shape(r, fields...) {
		return empty, errIAMUnavailable
	}
	values := map[string]string{}
	for _, field := range []string{"Path", "RoleName", "RoleId", "Arn", "CreateDate", "MaxSessionDuration"} {
		value, valid := queryLeaf(r.children[field], 2048)
		if !valid {
			return empty, errIAMUnavailable
		}
		values[field] = value
	}
	if !returnedUserNamePattern.MatchString(values["RoleName"]) ||
		!iamUserIDPattern.MatchString(values["RoleId"]) || !userPath(values["Path"]) {
		return empty, errIAMUnavailable
	}
	arn := values["Arn"]
	resource := "role" + values["Path"] + values["RoleName"]
	if len(arn) < 20 || len(arn) > 2048 || arn != "arn:aws:iam::"+account+":"+resource {
		parts := strings.SplitN(arn, ":", 6)
		if len(parts) == 6 && parts[0] == "arn" && parts[1] == "aws" && parts[2] == "iam" && parts[3] == "" &&
			accountPattern.MatchString(parts[4]) && parts[4] != account && parts[5] == resource {
			return empty, errIAMAccount
		}
		return empty, errIAMUnavailable
	}
	created, err := time.Parse(time.RFC3339Nano, values["CreateDate"])
	if err != nil || created.IsZero() || !strings.HasSuffix(values["CreateDate"], "Z") {
		return empty, errIAMUnavailable
	}
	duration, err := strconv.Atoi(values["MaxSessionDuration"])
	if err != nil || duration < 3600 || duration > 43200 || strconv.Itoa(duration) != values["MaxSessionDuration"] {
		return empty, errIAMUnavailable
	}
	var description *string
	if n := r.children["Description"]; n != nil {
		value := n.text.String()
		if len(n.children) != 0 || len(n.members) != 0 || !latinSource(value, 1000) {
			return empty, errIAMUnavailable
		}
		description = &value
	}
	document, ok := queryLeaf(r.children["AssumeRolePolicyDocument"], 786432)
	if !ok || !opaqueTrustDocument(document) {
		return empty, errIAMUnavailable
	}
	return Role{Name: values["RoleName"], ID: values["RoleId"], ARN: arn, Path: values["Path"], Created: values["CreateDate"], MaxSessionDuration: duration, Description: description}, nil
}

func latinSource(value string, max int) bool {
	if len(value) > 2*max || !utf8.ValidString(value) || utf8.RuneCountInString(value) > max {
		return false
	}
	for _, r := range value {
		if r != '\t' && r != '\n' && r != '\r' && (r < 0x20 || r > 0xff) {
			return false
		}
	}
	return true
}

func opaqueTrustDocument(encoded string) bool {
	if len(encoded) == 0 || len(encoded) > 786432 {
		return false
	}
	for i := 0; i < len(encoded); i++ {
		b := encoded[i]
		if b == '%' {
			if i+2 >= len(encoded) || !hexDigit(encoded[i+1]) || !hexDigit(encoded[i+2]) {
				return false
			}
			i += 2
		} else if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.ContainsRune("-._~", rune(b))) {
			return false
		}
	}
	source, err := url.PathUnescape(encoded)
	if err != nil || source == "" || !latinSource(source, 131072) {
		return false
	}
	decoder := json.NewDecoder(strings.NewReader(source))
	decoder.UseNumber()
	reader := boundedJSON{decoder: decoder}
	first, ok := reader.token()
	if !ok || first != json.Delim('{') || !reader.container('{', 1) {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}

func hexDigit(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

// Syntax only: no trust-policy schema, principal or permission interpretation.
type boundedJSON struct {
	decoder *json.Decoder
	tokens  int
}

func (r *boundedJSON) token() (json.Token, bool) {
	r.tokens++
	if r.tokens > 10000 {
		return nil, false
	}
	t, err := r.decoder.Token()
	return t, err == nil
}

func (r *boundedJSON) container(open json.Delim, depth int) bool {
	if depth > 16 {
		return false
	}
	keys := map[string]bool{}
	for r.decoder.More() {
		if open == '{' {
			t, ok := r.token()
			key, isString := t.(string)
			if !ok || !isString || keys[key] {
				return false
			}
			keys[key] = true
		}
		t, ok := r.token()
		if !ok {
			return false
		}
		if delimiter, isDelimiter := t.(json.Delim); isDelimiter {
			if (delimiter != '{' && delimiter != '[') || !r.container(delimiter, depth+1) {
				return false
			}
		}
	}
	end, ok := r.token()
	return ok && (open == '{' && end == json.Delim('}') || open == '[' && end == json.Delim(']'))
}
