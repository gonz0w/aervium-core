// SPDX-License-Identifier: BSD-3-Clause
// Package policy implements only the approved M1 identity policy grammar.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var actions = map[string]bool{}

func init() {
	for _, action := range strings.Fields("CreateUser GetUser ListUsers DeleteUser CreateAccessKey ListAccessKeys UpdateAccessKey DeleteAccessKey PutUserPolicy GetUserPolicy ListUserPolicies DeleteUserPolicy CreateRole GetRole ListRoles DeleteRole UpdateAssumeRolePolicy PutRolePolicy GetRolePolicy ListRolePolicies DeleteRolePolicy") {
		actions["iam:"+strings.ToLower(action)] = true
	}
	for _, action := range []string{"sts:getcalleridentity", "sts:assumerole", "iam:*", "sts:*", "*"} {
		actions[action] = true
	}
}

type Statement struct {
	Deny               bool
	Actions, Resources []string
}
type Document struct {
	Statements []Statement
	Size       int
}

// Parse rejects unknown/duplicate keys and unsupported constructs as one unit.
func Parse(text, account string) (Document, error) {
	raw, size, err := parseRoot(text)
	if err != nil {
		return Document{}, err
	}
	empty := Document{}
	result := Document{Size: size}
	for _, entry := range raw {
		var fields map[string]json.RawMessage
		if json.Unmarshal(entry, &fields) != nil || fields == nil || !keys(fields, "Sid", "Effect", "Action", "Resource") || !optionalString(fields, "Sid") {
			return empty, errors.New("invalid policy")
		}
		var effect string
		if json.Unmarshal(fields["Effect"], &effect) != nil || (effect != "Allow" && effect != "Deny") {
			return empty, errors.New("invalid policy")
		}
		aa, ok := stringsField(fields["Action"])
		if !ok {
			return empty, errors.New("invalid policy")
		}
		rr, ok := stringsField(fields["Resource"])
		if !ok {
			return empty, errors.New("invalid policy")
		}
		for i, a := range aa {
			aa[i] = strings.ToLower(a)
			if !actions[aa[i]] {
				return empty, errors.New("unsupported policy action")
			}
		}
		for _, r := range rr {
			if r != "*" && !ResourceARN(r, account) {
				return empty, errors.New("unsupported policy resource")
			}
		}
		result.Statements = append(result.Statements, Statement{Deny: effect == "Deny", Actions: aa, Resources: rr})
	}
	return result, nil
}
func parseRoot(text string) ([]json.RawMessage, int, error) {
	var empty []json.RawMessage
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) < 1 || utf8.RuneCountInString(text) > 131072 {
		return empty, 0, errors.New("invalid policy")
	}
	for _, r := range text {
		if r != '\t' && r != '\n' && r != '\r' && (r < 0x20 || r > 0xff) {
			return empty, 0, errors.New("invalid policy")
		}
	}
	if err := uniqueJSON([]byte(text)); err != nil {
		return empty, 0, errors.New("invalid policy")
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &root); err != nil || root == nil || !keys(root, "Version", "Id", "Statement") {
		return empty, 0, errors.New("invalid policy")
	}
	var version string
	if json.Unmarshal(root["Version"], &version) != nil || version != "2012-10-17" || !optionalString(root, "Id") {
		return empty, 0, errors.New("invalid policy")
	}
	var raw []json.RawMessage
	statement := bytes.TrimSpace(root["Statement"])
	if len(statement) == 0 {
		return empty, 0, errors.New("invalid policy")
	}
	if statement[0] == '{' {
		raw = []json.RawMessage{statement}
	} else if json.Unmarshal(statement, &raw) != nil {
		return empty, 0, errors.New("invalid policy")
	}
	if len(raw) == 0 || len(raw) > 64 {
		return empty, 0, errors.New("invalid policy")
	}
	size := 0
	for _, r := range text {
		if !strings.ContainsRune(" \t\r\n", r) {
			size++
		}
	}
	return raw, size, nil
}
func keys(fields map[string]json.RawMessage, allowed ...string) bool {
	for name := range fields {
		found := false
		for _, a := range allowed {
			found = found || name == a
		}
		if !found {
			return false
		}
	}
	return true
}
func optionalString(fields map[string]json.RawMessage, name string) bool {
	raw, ok := fields[name]
	if !ok {
		return true
	}
	var s string
	return stringValue(raw, &s)
}
func stringValue(raw json.RawMessage, value *string) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, value) == nil
}
func stringsField(raw json.RawMessage) ([]string, bool) {
	var s string
	if stringValue(raw, &s) {
		return []string{s}, s != ""
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		return nil, false
	}
	for _, s := range list {
		if s == "" {
			return nil, false
		}
	}
	return list, true
}

// ResourceARN admits exact same-account IAM user/role resources, never globbing.
func ResourceARN(value, account string) bool {
	prefix := "arn:aws:iam::" + account + ":"
	if len(account) != 12 || strings.Contains(value, "${") || !strings.HasPrefix(value, prefix) {
		return false
	}
	tail := strings.TrimPrefix(value, prefix)
	if !strings.HasPrefix(tail, "user/") && !strings.HasPrefix(tail, "role/") {
		return false
	}
	resource := tail[strings.IndexByte(tail, '/')+1:]
	slash := strings.LastIndexByte(resource, '/')
	name := resource[slash+1:]
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_+=,.@-", r)) {
			return false
		}
	}
	path := "/"
	if slash >= 0 {
		path = "/" + resource[:slash+1]
	}
	if len(path) > 512 {
		return false
	}
	for _, r := range path {
		if r < 0x21 || r > 0x7e || strings.ContainsRune("*?", r) {
			return false
		}
	}
	return true
}

// Decision returns an allow only when no applicable explicit deny exists.
func Decision(documents []Document, action, resource string) bool {
	allowed, denied := Evaluate(documents, action, resource)
	return allowed && !denied
}

// Evaluate distinguishes implicit deny from an applicable explicit deny.
func Evaluate(documents []Document, action, resource string) (bool, bool) {
	allowed := false
	action = strings.ToLower(action)
	service, _, _ := strings.Cut(action, ":")
	for _, document := range documents {
		for _, s := range document.Statements {
			actionMatch := false
			for _, a := range s.Actions {
				actionMatch = actionMatch || a == action || a == "*" || a == service+":*"
			}
			resourceMatch := false
			for _, r := range s.Resources {
				resourceMatch = resourceMatch || r == resource || r == "*"
			}
			if actionMatch && resourceMatch {
				if s.Deny {
					return false, true
				}
				allowed = true
			}
		}
	}
	return allowed, false
}

func uniqueJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 8 {
			return errors.New("policy nesting limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if d, ok := token.(json.Delim); ok {
			switch d {
			case '{':
				seen := map[string]bool{}
				for decoder.More() {
					key, err := decoder.Token()
					if err != nil {
						return err
					}
					name, ok := key.(string)
					if !ok || seen[name] {
						return errors.New("duplicate key")
					}
					seen[name] = true
					if err := walk(depth + 1); err != nil {
						return err
					}
				}
			case '[':
				for decoder.More() {
					if err := walk(depth + 1); err != nil {
						return err
					}
				}
			default:
				return errors.New("invalid delimiter")
			}
			_, err = decoder.Token()
			return err
		}
		return nil
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}
