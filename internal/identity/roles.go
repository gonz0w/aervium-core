// SPDX-License-Identifier: BSD-3-Clause
package identity

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/policy"
	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

const MaxRoles = 100
const MaxSessions = 1000
const MaxRolePolicySize = 10240
const MaxTrustPolicySize = 2048

type Role struct {
	Path                     string    `xml:"Path"`
	RoleName                 string    `xml:"RoleName"`
	RoleID                   string    `xml:"RoleId"`
	ARN                      string    `xml:"Arn"`
	CreateDate               time.Time `xml:"CreateDate"`
	AssumeRolePolicyDocument string    `xml:"AssumeRolePolicyDocument"`
	MaxSessionDuration       int       `xml:"MaxSessionDuration"`
	Description              *string   `xml:"Description,omitempty"`
}
type roleRecord struct {
	Role
	trust     policy.TrustDocument
	trustText string
	policies  map[string]savedPolicy
}
type SessionCredentials struct {
	AccessKeyID string    `xml:"AccessKeyId"`
	Secret      string    `xml:"SecretAccessKey"`
	Token       string    `xml:"SessionToken"`
	Expiration  time.Time `xml:"Expiration"`
}
type AssumedRoleUser struct {
	ARN string `xml:"Arn"`
	ID  string `xml:"AssumedRoleId"`
}
type SessionResult struct {
	Credentials      SessionCredentials `xml:"Credentials"`
	User             AssumedRoleUser    `xml:"AssumedRoleUser"`
	PackedPolicySize int                `xml:"PackedPolicySize"`
}
type sessionRecord struct {
	principal        sigv4.Principal
	roleName, secret string
	tokenHash        [32]byte
	expires          time.Time
}

func roleAction(action string) bool {
	switch action {
	case "CreateRole", "GetRole", "ListRoles", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "GetRolePolicy", "ListRolePolicies", "DeleteRolePolicy":
		return true
	}
	return false
}
func (s *Store) roleARN(path, name string) string {
	return "arn:aws:iam::" + s.config.Account + ":role" + path + name
}
func copyRole(role Role) Role {
	if role.Description != nil {
		value := *role.Description
		role.Description = &value
	}
	return role
}
func encoded(text string) string { return strings.ReplaceAll(url.QueryEscape(text), "+", "%20") }
func documents(policies map[string]savedPolicy) []policy.Document {
	result := make([]policy.Document, 0, len(policies))
	for _, p := range policies {
		result = append(result, p.document)
	}
	return result
}
func (s *Store) parseTrust(text string) (policy.TrustDocument, error) {
	return policy.ParseTrust(text, s.config.Account, func(arn string) (string, bool) {
		for _, u := range s.users {
			if u.ARN == arn {
				return u.UserID, true
			}
		}
		return "", false
	})
}

// executeRole is called only with the operation lock held and a revalidated actor.
func (s *Store) executeRole(ctx context.Context, principal sigv4.Principal, actor *actorRecord, action string, p url.Values, admit func(string, string) bool) (Result, *sigv4.Error) {
	empty := Result{}
	if err := validate(action, p); err != nil {
		return empty, err
	}
	if ctx.Err() != nil {
		return empty, apiError("RequestExpired", 400)
	}
	if action == "AssumeRole" {
		return s.assume(ctx, principal, actor, p, admit)
	}
	name := p.Get("RoleName")
	target := s.roles[strings.ToLower(name)]
	resource := s.roleARN("/", name)
	if action == "ListRoles" {
		resource = "*"
	} else if action == "CreateRole" {
		path := p.Get("Path")
		if path == "" {
			path = "/"
		}
		resource = s.roleARN(path, name)
	} else if target != nil {
		resource = target.ARN
	}
	if !policy.Decision(documents(actor.policies), "iam:"+action, resource) {
		return empty, apiError("AccessDenied", 403)
	}
	if action != "CreateRole" && action != "ListRoles" && target == nil {
		return empty, apiError("NoSuchEntity", 404)
	}
	result, commit, undo, err := s.planRole(action, p, name, target)
	if err != nil {
		return empty, err
	}
	resourceID := ""
	if target != nil {
		resourceID = target.RoleID
	}
	if result.Role != nil {
		resourceID = result.Role.RoleID
	}
	if commit == nil {
		if !safeAdmit(admit, "result", resourceID) {
			return empty, apiError("InternalFailure", 500)
		}
		return result, nil
	}
	if !safeAdmit(admit, "attempt", resourceID) {
		return empty, apiError("InternalFailure", 500)
	}
	if ctx.Err() != nil {
		return empty, apiError("RequestExpired", 400)
	}
	if s.actor(principal) == nil {
		return empty, apiError("UnrecognizedClientException", 403)
	}
	commit()
	if !safeAdmit(admit, "result", resourceID) {
		undo()
		return empty, apiError("InternalFailure", 500)
	}
	return result, nil
}
func (s *Store) planRole(action string, p url.Values, name string, target *roleRecord) (Result, func(), func(), *sigv4.Error) {
	result := Result{}
	var commit, undo func()
	fail := func(code string, status int) (Result, func(), func(), *sigv4.Error) {
		return Result{}, nil, nil, apiError(code, status)
	}
	switch action {
	case "CreateRole":
		if target != nil {
			return fail("EntityAlreadyExists", 409)
		}
		if len(s.roles) >= MaxRoles {
			return fail("LimitExceeded", 409)
		}
		trust, err := s.parseTrust(p.Get("AssumeRolePolicyDocument"))
		if err != nil {
			return fail("MalformedPolicyDocument", 400)
		}
		if trust.Size > MaxTrustPolicySize {
			return fail("LimitExceeded", 409)
		}
		id, err := s.stableID("AROA")
		if err != nil {
			return fail("InternalFailure", 500)
		}
		path := p.Get("Path")
		if path == "" {
			path = "/"
		}
		duration := 3600
		if p.Get("MaxSessionDuration") != "" {
			duration, _ = strconv.Atoi(p.Get("MaxSessionDuration"))
		}
		role := &roleRecord{Role: Role{Path: path, RoleName: name, RoleID: id, ARN: s.roleARN(path, name), CreateDate: s.config.Clock().UTC(), AssumeRolePolicyDocument: encoded(p.Get("AssumeRolePolicyDocument")), MaxSessionDuration: duration, Description: nil}, trust: trust, trustText: p.Get("AssumeRolePolicyDocument"), policies: map[string]savedPolicy{}}
		if value, ok := p["Description"]; ok {
			description := value[0]
			role.Description = &description
		}
		copyRole := copyRole(role.Role)
		result.Role = &copyRole
		index := strings.ToLower(name)
		commit = func() { s.roles[index] = role }
		undo = func() { delete(s.roles, index) }
	case "GetRole":
		copyRole := copyRole(target.Role)
		result.Role = &copyRole
	case "DeleteRole":
		if len(target.policies) != 0 {
			return fail("DeleteConflict", 409)
		}
		index := strings.ToLower(name)
		removed := map[string]*sessionRecord{}
		for id, session := range s.sessions {
			if session.principal.RoleID == target.RoleID {
				removed[id] = session
			}
		}
		commit = func() {
			delete(s.roles, index)
			for id := range removed {
				delete(s.sessions, id)
			}
		}
		undo = func() {
			s.roles[index] = target
			for id, session := range removed {
				s.sessions[id] = session
			}
		}
	case "UpdateAssumeRolePolicy":
		text := p.Get("PolicyDocument")
		trust, err := s.parseTrust(text)
		if err != nil {
			return fail("MalformedPolicyDocument", 400)
		}
		if trust.Size > MaxTrustPolicySize {
			return fail("LimitExceeded", 409)
		}
		oldTrust, oldText, oldEncoded := target.trust, target.trustText, target.AssumeRolePolicyDocument
		commit = func() { target.trust = trust; target.trustText = text; target.AssumeRolePolicyDocument = encoded(text) }
		undo = func() {
			target.trust = oldTrust
			target.trustText = oldText
			target.AssumeRolePolicyDocument = oldEncoded
		}
	case "PutRolePolicy":
		text := p.Get("PolicyDocument")
		doc, err := policy.Parse(text, s.config.Account)
		if err != nil {
			return fail("MalformedPolicyDocument", 400)
		}
		n := p.Get("PolicyName")
		old, exists := target.policies[n]
		if !exists && len(target.policies) >= MaxPolicies {
			return fail("LimitExceeded", 409)
		}
		size := doc.Size
		for key, pol := range target.policies {
			if key != n {
				size += pol.document.Size
			}
		}
		if size > MaxRolePolicySize {
			return fail("LimitExceeded", 409)
		}
		commit = func() { target.policies[n] = savedPolicy{text, doc} }
		undo = func() {
			if exists {
				target.policies[n] = old
			} else {
				delete(target.policies, n)
			}
		}
	case "GetRolePolicy":
		saved, exists := target.policies[p.Get("PolicyName")]
		if !exists {
			return fail("NoSuchEntity", 404)
		}
		result.RoleName = target.RoleName
		result.PolicyName = p.Get("PolicyName")
		result.PolicyDocument = encoded(saved.text)
	case "DeleteRolePolicy":
		n := p.Get("PolicyName")
		old, exists := target.policies[n]
		if !exists {
			return fail("NoSuchEntity", 404)
		}
		commit = func() { delete(target.policies, n) }
		undo = func() { target.policies[n] = old }
	case "ListRoles", "ListRolePolicies":
		size := 100
		if p.Get("MaxItems") != "" {
			size, _ = strconv.Atoi(p.Get("MaxItems"))
		}
		prefix := p.Get("PathPrefix")
		if action == "ListRoles" && prefix == "" {
			prefix = "/"
		}
		targetID := ""
		if target != nil && action != "ListRoles" {
			targetID = target.RoleID
		}
		binding := sha256.Sum256([]byte(s.config.Account + "\x00" + action + "\x00" + targetID + "\x00" + prefix))
		cursor := ""
		if p.Get("Marker") != "" {
			var ok bool
			cursor, ok = s.decodeMarker(p.Get("Marker"), binding)
			if !ok {
				return fail("ValidationError", 400)
			}
		}
		var names []string
		if action == "ListRoles" {
			for _, role := range s.roles {
				if strings.HasPrefix(role.Path, prefix) && role.RoleName > cursor {
					names = append(names, role.RoleName)
				}
			}
		} else {
			for n := range target.policies {
				if n > cursor {
					names = append(names, n)
				}
			}
		}
		sort.Strings(names)
		if len(names) > size {
			names = names[:size]
			result.IsTruncated = true
			result.Marker = s.encodeMarker(names[len(names)-1], binding)
		}
		if action == "ListRoles" {
			for _, n := range names {
				result.Roles = append(result.Roles, copyRole(s.roles[strings.ToLower(n)].Role))
			}
		} else {
			result.PolicyNames = names
		}
	}
	return result, commit, undo, nil
}

func (s *Store) assume(ctx context.Context, principal sigv4.Principal, actor *actorRecord, p url.Values, admit func(string, string) bool) (Result, *sigv4.Error) {
	empty := Result{}
	if principal.RoleID != "" {
		return empty, apiError("AccessDenied", 403)
	}
	arn := p.Get("RoleArn")
	if len(arn) < 20 || len(arn) > 2048 || !policy.ResourceARN(arn, s.config.Account) || !strings.HasPrefix(arn, "arn:aws:iam::"+s.config.Account+":role/") {
		return empty, apiError("ValidationError", 400)
	}
	var role *roleRecord
	for _, r := range s.roles {
		if r.ARN == arn {
			role = r
			break
		}
	}
	if role == nil {
		return empty, apiError("NoSuchEntity", 404)
	}
	allowed, denied := policy.Evaluate(documents(actor.policies), "sts:AssumeRole", role.ARN)
	direct, root, trustDenied := policy.TrustDecision(role.trust, actor.UserID, p.Get("ExternalId"))
	if denied || trustDenied || !(direct || root && allowed) {
		return empty, apiError("AccessDenied", 403)
	}
	duration := 3600
	if p.Get("DurationSeconds") != "" {
		duration, _ = strconv.Atoi(p.Get("DurationSeconds"))
	}
	if duration > role.MaxSessionDuration {
		return empty, apiError("ValidationError", 400)
	}
	now := s.config.Clock().UTC()
	// The sweep examines at most the configured 1,000 stored records, without timers.
	for id, session := range s.sessions {
		if !now.Before(session.expires) {
			delete(s.sessions, id)
		}
	}
	if len(s.sessions) >= MaxSessions {
		return empty, apiError("LimitExceeded", 409)
	}
	id, err := s.randomName("ASIA", 10, 16)
	if err != nil || s.keys[id] != nil || s.sessions[id] != nil {
		return empty, apiError("InternalFailure", 500)
	}
	var secretRaw [30]byte
	var tokenRaw [32]byte
	if _, err := io.ReadFull(s.config.Random, secretRaw[:]); err != nil {
		return empty, apiError("InternalFailure", 500)
	}
	if _, err := io.ReadFull(s.config.Random, tokenRaw[:]); err != nil {
		return empty, apiError("InternalFailure", 500)
	}
	if s.generation == ^uint64(0) {
		return empty, apiError("InternalFailure", 500)
	}
	s.generation++
	secret := base64.StdEncoding.EncodeToString(secretRaw[:])
	token := base64.RawURLEncoding.EncodeToString(tokenRaw[:])
	sessionName := p.Get("RoleSessionName")
	userID := role.RoleID + ":" + sessionName
	sessionARN := "arn:aws:sts::" + s.config.Account + ":assumed-role/" + role.RoleName + "/" + sessionName
	expires := now.Add(time.Duration(duration) * time.Second)
	session := &sessionRecord{principal: sigv4.Principal{RoleID: role.RoleID, CredentialID: id, CredentialGeneration: s.generation, Account: s.config.Account, UserID: userID, ARN: sessionARN}, roleName: role.RoleName, secret: secret, tokenHash: sha256.Sum256([]byte(token)), expires: expires}
	result := Result{Session: &SessionResult{Credentials: SessionCredentials{AccessKeyID: id, Secret: secret, Token: token, Expiration: expires}, User: AssumedRoleUser{ARN: sessionARN, ID: userID}}}
	if !safeAdmit(admit, "attempt", role.RoleID) {
		return empty, apiError("InternalFailure", 500)
	}
	if ctx.Err() != nil {
		return empty, apiError("RequestExpired", 400)
	}
	s.sessions[id] = session
	if !safeAdmit(admit, "result", role.RoleID) {
		delete(s.sessions, id)
		return empty, apiError("InternalFailure", 500)
	}
	return result, nil
}
