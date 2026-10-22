// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/policy"
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Detached public decisions only. The caller must still own its original locked
// snapshot, authenticate, perform private cursor use and commit the result audit.
type runtimeIAMDocument struct {
	kind        uint16
	owner, name string
}
type runtimeIAMReadResult struct {
	value     identity.Result
	documents []runtimeIAMDocument
	resource  string
	last      string
	truncated bool
}

func runtimeIAMError(code string, status int) *sigv4.Error {
	return &sigv4.Error{Code: code, Message: "The durable identity request could not be completed.", Status: status}
}
func runtimeIAMReadAction(action string) bool {
	switch action {
	case "GetUser", "ListUsers", "ListAccessKeys", "GetUserPolicy", "ListUserPolicies", "GetRole", "ListRoles", "GetRolePolicy", "ListRolePolicies":
		return true
	}
	return false
}
func runtimeIAMActor(state statecontrol.HydratedState, principal sigv4.Principal) *statecontrol.Principal {
	id := principal.UserID
	if principal.RoleID != "" {
		id = principal.RoleID
	}
	if principal.Account != string(state.Control.Binding.Account[:]) {
		return nil
	}
	for i := range state.Principals {
		if state.Principals[i].ID == id {
			return &state.Principals[i]
		}
	}
	return nil
}
func runtimeIAMTarget(state statecontrol.HydratedState, principal sigv4.Principal, action string, p url.Values) (*statecontrol.Principal, *sigv4.Error) {
	actor := runtimeIAMActor(state, principal)
	if actor == nil {
		return nil, runtimeIAMError("UnrecognizedClientException", 403)
	}
	role := strings.Contains(action, "Role")
	field, kind, category := "UserName", uint16(1), "user"
	if role {
		field, kind, category = "RoleName", 2, "role"
	}
	name := p.Get(field)
	list := action == "ListUsers" || action == "ListRoles"
	create := action == "CreateUser" || action == "CreateRole"
	if name == "" && !list {
		if role || principal.RoleID != "" {
			return nil, runtimeIAMError("ValidationError", 400)
		}
		name = actor.Name
	}
	var target *statecontrol.Principal
	for i := range state.Principals {
		if state.Principals[i].Kind == kind && strings.EqualFold(state.Principals[i].Name, name) {
			target = &state.Principals[i]
			break
		}
	}
	path := "/"
	if create && p.Get("Path") != "" {
		path = p.Get("Path")
	}
	resource := "arn:aws:iam::" + principal.Account + ":" + category + path + name
	if target != nil && !create {
		resource = target.ARN
	}
	if list {
		resource = "*"
	}
	documents := make([]policy.Document, 0, len(actor.Policies))
	for _, p := range actor.Policies {
		documents = append(documents, p.Document)
	}
	if !policy.Decision(documents, "iam:"+action, resource) {
		return nil, runtimeIAMError("AccessDenied", 403)
	}
	if !list && !create && target == nil {
		return nil, runtimeIAMError("NoSuchEntity", 404)
	}
	return target, nil
}
func runtimeUser(p statecontrol.Principal) identity.User {
	return identity.User{Path: p.Path, UserName: p.Name, UserID: p.ID, ARN: p.ARN, CreateDate: time.Unix(p.Created.Seconds, int64(p.Created.Nanoseconds)).UTC()}
}
func runtimeRole(p statecontrol.Principal) identity.Role {
	var description *string
	if p.Description != nil {
		copy := *p.Description
		description = &copy
	}
	return identity.Role{Path: p.Path, RoleName: p.Name, RoleID: p.ID, ARN: p.ARN, CreateDate: time.Unix(p.Created.Seconds, int64(p.Created.Nanoseconds)).UTC(), MaxSessionDuration: int(p.MaxSessionSeconds), Description: description}
}
func runtimeIAMRead(state statecontrol.HydratedState, principal sigv4.Principal, action string, p url.Values, cursor string) (out runtimeIAMReadResult, public *sigv4.Error) {
	if !runtimeIAMReadAction(action) {
		return out, runtimeIAMError("InvalidAction", 400)
	}
	if e := identity.ValidateRequest(action, p); e != nil {
		return out, e
	}
	target, e := runtimeIAMTarget(state, principal, action, p)
	if e != nil {
		return out, e
	}
	if target != nil {
		out.resource = target.ID
	}
	switch action {
	case "GetUser":
		u := runtimeUser(*target)
		out.value.User = &u
		return out, nil
	case "GetRole":
		r := runtimeRole(*target)
		out.value.Role = &r
		out.documents = []runtimeIAMDocument{{1, target.ID, ""}}
		return out, nil
	case "GetUserPolicy", "GetRolePolicy":
		for _, policy := range target.Policies {
			if policy.Name == p.Get("PolicyName") {
				kind := uint16(2)
				out.value.UserName = target.Name
				if target.Kind == 2 {
					kind = 3
					out.value.UserName = ""
					out.value.RoleName = target.Name
				}
				out.value.PolicyName = policy.Name
				out.documents = []runtimeIAMDocument{{kind, target.ID, policy.Name}}
				return out, nil
			}
		}
		return out, runtimeIAMError("NoSuchEntity", 404)
	}
	limit := 100
	if p.Get("MaxItems") != "" {
		limit, _ = strconv.Atoi(p.Get("MaxItems"))
	}
	prefix := p.Get("PathPrefix")
	if prefix == "" {
		prefix = "/"
	}
	names := []string{}
	switch action {
	case "ListUsers", "ListRoles":
		kind := uint16(1)
		if action == "ListRoles" {
			kind = 2
		}
		for _, v := range state.Principals {
			if v.Kind == kind && strings.HasPrefix(v.Path, prefix) && v.Name > cursor {
				names = append(names, v.Name)
			}
		}
	case "ListAccessKeys":
		for _, v := range state.Credentials {
			if v.Kind == 3 && v.OwnerID == target.ID && v.ID > cursor {
				names = append(names, v.ID)
			}
		}
	case "ListUserPolicies", "ListRolePolicies":
		for _, v := range target.Policies {
			if v.Name > cursor {
				names = append(names, v.Name)
			}
		}
	}
	sort.Strings(names)
	if len(names) > limit {
		names = names[:limit]
		out.truncated = true
		out.last = names[len(names)-1]
	}
	for _, name := range names {
		switch action {
		case "ListUsers", "ListRoles":
			for _, v := range state.Principals {
				if v.Name == name && (action == "ListUsers" && v.Kind == 1 || action == "ListRoles" && v.Kind == 2) {
					if v.Kind == 1 {
						out.value.Users = append(out.value.Users, runtimeUser(v))
					} else {
						out.value.Roles = append(out.value.Roles, runtimeRole(v))
						out.documents = append(out.documents, runtimeIAMDocument{1, v.ID, ""})
					}
				}
			}
		case "ListAccessKeys":
			for _, v := range state.Credentials {
				if v.ID == name && v.OwnerID == target.ID {
					out.value.Keys = append(out.value.Keys, identity.KeyMetadata{UserName: target.Name, AccessKeyID: v.ID, Status: v.Status, CreateDate: time.Unix(v.Issued.Seconds, int64(v.Issued.Nanoseconds)).UTC()})
				}
			}
		default:
			out.value.PolicyNames = append(out.value.PolicyNames, name)
		}
	}
	out.value.IsTruncated = out.truncated
	return out, nil
}

func runtimeMarkerBinding(account, action, target, prefix string) [32]byte {
	return sha256.Sum256([]byte(account + "\x00" + action + "\x00" + target + "\x00" + prefix))
}

// Preserve exactly cursor_contract1/M1 wire and HMAC semantics. Only the fixed
// original parent calls these with the current typed-open purpose5 material.
func runtimeMarkerEncode(key [32]byte, binding [32]byte, cursor string) string {
	data := append([]byte{1}, binding[:]...)
	data = append(data, []byte(cursor)...)
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(data)
	return base64.RawURLEncoding.EncodeToString(append(data, mac.Sum(nil)...))
}
func runtimeMarkerDecode(key [32]byte, binding [32]byte, value string) (string, bool) {
	if len(value) > 320 {
		return "", false
	}
	data, e := base64.RawURLEncoding.DecodeString(value)
	if e != nil || len(data) < 66 || data[0] != 1 {
		return "", false
	}
	payload, tag := data[:len(data)-32], data[len(data)-32:]
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(payload)
	if !hmac.Equal(tag, mac.Sum(nil)) || !hmac.Equal(payload[1:33], binding[:]) {
		return "", false
	}
	return string(payload[33:]), true
}

// ListRoles may return fewer than MaxItems. Bound its actual escaped XML to the
// Console's one-MiB response contract, retaining the same cursor wire/meaning.
// Reserve4096 for the envelope/request-ID/marker, and32 per member tag spelling.
func runtimeRolePageSize(role identity.Role) (int, error) {
	wire, e := xml.Marshal(role)
	if e != nil {
		return 0, e
	}
	return len(wire) + 32, nil
}
