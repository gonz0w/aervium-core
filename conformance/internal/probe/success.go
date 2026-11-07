// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"bytes"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
	"time"
)

// Admission limits for the independent harness, not new Core API quotas.
const successBodyLimit = 1 << 20

type successNode struct {
	name     string
	text     strings.Builder
	children []*successNode
}

type successField struct {
	children                  map[string]successField
	optional, repeated, empty bool
	format                    func(string) bool
}

func successText() successField { return successField{} }
func successObject(fields map[string]successField) successField {
	return successField{children: fields}
}
func successDate(s string) bool {
	t, err := time.Parse(time.RFC3339Nano, s)
	return err == nil && !t.IsZero() && strings.HasSuffix(s, "Z")
}
func successDateField() successField { return successField{format: successDate} }

// Shapes come from the approved operation subset. No product types/serializers
// are imported, and unsupported response extensions are not admitted.
func successResult(action string) (string, successField, bool) {
	user := successObject(map[string]successField{"Path": successText(), "UserName": successText(), "UserId": successText(), "Arn": successText(), "CreateDate": successDateField()})
	role := successObject(map[string]successField{"Path": successText(), "RoleName": successText(), "RoleId": successText(), "Arn": successText(), "CreateDate": successDateField(),
		"AssumeRolePolicyDocument": successText(), "Description": {optional: true, empty: true}, "MaxSessionDuration": {format: func(s string) bool {
			n, err := strconv.Atoi(s)
			return err == nil && strconv.Itoa(n) == s && n >= 3600 && n <= 43200
		}}})
	key := successObject(map[string]successField{"UserName": successText(), "AccessKeyId": successText(), "Status": {format: func(s string) bool { return s == "Active" || s == "Inactive" }}, "CreateDate": successDateField()})
	list := func(name string, member successField) successField {
		member.optional, member.repeated = true, true
		return successObject(map[string]successField{name: successObject(map[string]successField{"member": member}), "IsTruncated": {format: func(s string) bool { return s == "true" || s == "false" }}, "Marker": {optional: true}})
	}
	switch action {
	case "CreateUser", "GetUser":
		return "iam", successObject(map[string]successField{"User": user}), true
	case "CreateRole", "GetRole":
		return "iam", successObject(map[string]successField{"Role": role}), true
	case "CreateAccessKey":
		key.children["SecretAccessKey"] = successText()
		return "iam", successObject(map[string]successField{"AccessKey": key}), true
	case "ListUsers":
		return "iam", list("Users", user), true
	case "ListRoles":
		return "iam", list("Roles", role), true
	case "ListAccessKeys":
		return "iam", list("AccessKeyMetadata", key), true
	case "ListUserPolicies", "ListRolePolicies":
		return "iam", list("PolicyNames", successText()), true
	case "GetUserPolicy":
		return "iam", successObject(map[string]successField{"UserName": successText(), "PolicyName": successText(), "PolicyDocument": successText()}), true
	case "GetRolePolicy":
		return "iam", successObject(map[string]successField{"RoleName": successText(), "PolicyName": successText(), "PolicyDocument": successText()}), true
	case "DeleteUser", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "DeleteUserPolicy", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "DeleteRolePolicy":
		return "iam", successField{}, true
	case "GetCallerIdentity":
		return "sts", successObject(map[string]successField{"UserId": successText(), "Account": {format: func(s string) bool { return len(s) == 12 && strings.Trim(s, "0123456789") == "" }}, "Arn": successText()}), true
	case "AssumeRole":
		return "sts", successObject(map[string]successField{
			"Credentials":     successObject(map[string]successField{"AccessKeyId": successText(), "SecretAccessKey": successText(), "SessionToken": successText(), "Expiration": successDateField()}),
			"AssumedRoleUser": successObject(map[string]successField{"Arn": successText(), "AssumedRoleId": successText()}), "PackedPolicySize": {format: func(s string) bool { return s == "0" }}}), true
	default:
		return "", successField{}, false
	}
}

func successFields(node *successNode, field successField) bool {
	text := node.text.String()
	if field.children == nil {
		return len(node.children) == 0 && (field.empty || strings.TrimSpace(text) != "") && (field.format == nil || field.format(text))
	}
	if strings.Trim(text, " \t\r\n") != "" {
		return false
	}
	seen := make(map[string]int)
	var truncated, marker string
	for _, child := range node.children {
		spec, ok := field.children[child.name]
		seen[child.name]++
		if !ok || (!spec.repeated && seen[child.name] > 1) || seen[child.name] > 1000 || !successFields(child, spec) {
			return false
		}
		if child.name == "IsTruncated" {
			truncated = child.text.String()
		}
		if child.name == "Marker" {
			marker = child.text.String()
		}
	}
	for name, spec := range field.children {
		if !spec.optional && seen[name] == 0 {
			return false
		}
	}
	if _, list := field.children["IsTruncated"]; list {
		if truncated == "true" {
			return marker != ""
		}
		return seen["Marker"] == 0
	}
	return true
}

// querySuccessEnvelope verifies exact bounded XML structure and correlated ID.
// Values and credentials remain in memory; reports retain their existing cases.
func querySuccessEnvelope(data []byte, service string, status int, action, id string) bool {
	if len(action) > 32 || status != 200 || !validRequestID(id) || len(data) > successBodyLimit {
		return false
	}
	expectedService, result, known := successResult(action)
	if !known || service != expectedService {
		return false
	}
	rootSpec := successObject(map[string]successField{"ResponseMetadata": successObject(map[string]successField{"RequestId": {format: func(s string) bool { return s == id }}})})
	if result.children != nil {
		rootSpec.children[action+"Result"] = result
	}
	var root *successNode
	var stack []*successNode
	declared := false
	decoder := xml.NewDecoder(bytes.NewReader(data))
	for count := 0; ; count++ {
		if count >= 65536 {
			return false
		}
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		switch v := token.(type) {
		case xml.StartElement:
			if v.Name.Space != queryNamespace(service) || len(stack) >= 5 {
				return false
			}
			attributes := make(map[xml.Name]bool)
			for _, a := range v.Attr {
				if attributes[a.Name] || (a.Name.Space != "xmlns" && (a.Name.Space != "" || a.Name.Local != "xmlns")) {
					return false
				}
				attributes[a.Name] = true
			}
			node := &successNode{name: v.Name.Local}
			if len(stack) == 0 {
				if root != nil || v.Name.Local != action+"Response" {
					return false
				}
				root = node
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, node)
			}
			stack = append(stack, node)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1].name != v.Name.Local || v.Name.Space != queryNamespace(service) {
				return false
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if strings.Trim(string(v), " \t\r\n") != "" {
					return false
				}
			} else {
				stack[len(stack)-1].text.Write(v)
			}
		case xml.ProcInst:
			if declared || root != nil || v.Target != "xml" || !bytes.HasPrefix(data, []byte("<?xml")) || !validXMLDeclaration(v.Inst) {
				return false
			}
			declared = true
		case xml.Comment:
		default:
			return false
		}
	}
	return root != nil && len(stack) == 0 && successFields(root, rootSpec)
}
