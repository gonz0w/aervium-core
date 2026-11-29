// SPDX-License-Identifier: BSD-3-Clause
// Package identity owns the account-scoped, ephemeral M1 identity and session state.
package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/policy"
	"github.com/gonz0w/aervium-core/internal/sigv4"
)

const MaxUsers = 100
const MaxPolicies = 10
const MaxKeys = 2
const MaxUserPolicySize = 2048

type User struct {
	Path       string    `xml:"Path"`
	UserName   string    `xml:"UserName"`
	UserID     string    `xml:"UserId"`
	ARN        string    `xml:"Arn"`
	CreateDate time.Time `xml:"CreateDate"`
}
type KeyMetadata struct {
	UserName    string    `xml:"UserName"`
	AccessKeyID string    `xml:"AccessKeyId"`
	Status      string    `xml:"Status"`
	CreateDate  time.Time `xml:"CreateDate"`
}
type AccessKey struct {
	KeyMetadata
	Secret string `xml:"SecretAccessKey"`
}
type Result struct {
	User                                           *User
	Users                                          []User
	Key                                            *AccessKey
	Keys                                           []KeyMetadata
	UserName, RoleName, PolicyName, PolicyDocument string
	Role                                           *Role
	Roles                                          []Role
	Session                                        *SessionResult
	PolicyNames                                    []string
	IsTruncated                                    bool
	Marker                                         string
}
type userRecord struct {
	User
	policies map[string]savedPolicy
	keys     map[string]*keyRecord
}
type savedPolicy struct {
	text     string
	document policy.Document
}
type keyRecord struct {
	generation uint64
	KeyMetadata
	secret string
	userID string
}
type Config struct {
	Account                                          string
	Clock                                            func() time.Time
	Random                                           io.Reader
	BootstrapUserID, BootstrapKeyID, BootstrapSecret string
}
type Store struct {
	generation uint64
	mu         sync.Mutex
	config     Config
	users      map[string]*userRecord
	keys       map[string]*keyRecord
	roles      map[string]*roleRecord
	sessions   map[string]*sessionRecord
	markerKey  [32]byte
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]+$`)
var keyPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
var accountPattern = regexp.MustCompile(`^[0-9]{12}$`)

// Fields defines exactly the implemented request subset, excluding Action/Version.
var fields = map[string][]string{
	"CreateUser": {"UserName", "Path"}, "GetUser": {"UserName"}, "ListUsers": {"PathPrefix", "Marker", "MaxItems"}, "DeleteUser": {"UserName"},
	"CreateAccessKey": {"UserName"}, "ListAccessKeys": {"UserName", "Marker", "MaxItems"}, "UpdateAccessKey": {"UserName", "AccessKeyId", "Status"}, "DeleteAccessKey": {"UserName", "AccessKeyId"},
	"CreateRole": {"RoleName", "AssumeRolePolicyDocument", "Path", "Description", "MaxSessionDuration"}, "GetRole": {"RoleName"}, "ListRoles": {"PathPrefix", "Marker", "MaxItems"}, "DeleteRole": {"RoleName"},
	"UpdateAssumeRolePolicy": {"RoleName", "PolicyDocument"}, "PutRolePolicy": {"RoleName", "PolicyName", "PolicyDocument"}, "GetRolePolicy": {"RoleName", "PolicyName"}, "ListRolePolicies": {"RoleName", "Marker", "MaxItems"}, "DeleteRolePolicy": {"RoleName", "PolicyName"},
	"AssumeRole":    {"RoleArn", "RoleSessionName", "DurationSeconds", "ExternalId"},
	"PutUserPolicy": {"UserName", "PolicyName", "PolicyDocument"}, "GetUserPolicy": {"UserName", "PolicyName"}, "ListUserPolicies": {"UserName", "Marker", "MaxItems"}, "DeleteUserPolicy": {"UserName", "PolicyName"},
}

func Supported(action string) bool { _, ok := fields[action]; return ok }

// ValidateRequest checks the existing public parameter grammar only. It does not
// authenticate an actor, authorize an action or admit a durable transaction.
func ValidateRequest(action string, parameters url.Values) *sigv4.Error {
	return validate(action, parameters)
}
func FieldSupported(action, name string) bool {
	for _, f := range fields[action] {
		if f == name {
			return true
		}
	}
	return false
}

func New(config Config) (*Store, error) {
	if !accountPattern.MatchString(config.Account) || config.Clock == nil || config.Random == nil || config.BootstrapUserID == "" || config.BootstrapKeyID == "" || config.BootstrapSecret == "" {
		return nil, errors.New("invalid identity configuration")
	}
	s := &Store{config: config, users: map[string]*userRecord{}, keys: map[string]*keyRecord{}, roles: map[string]*roleRecord{}, sessions: map[string]*sessionRecord{}}
	if _, err := io.ReadFull(config.Random, s.markerKey[:]); err != nil {
		return nil, errors.New("identity randomness unavailable")
	}
	// The bootstrap actor goes through the same policy evaluation as every user.
	actions := make([]string, 0, len(fields))
	for action := range fields {
		if action != "AssumeRole" {
			actions = append(actions, "iam:"+action)
		}
	}
	actions = append(actions, "sts:AssumeRole")
	sort.Strings(actions)
	data, err := json.Marshal(struct {
		Version   string
		Statement []struct {
			Effect   string
			Action   []string
			Resource string
		}
	}{Version: "2012-10-17", Statement: []struct {
		Effect   string
		Action   []string
		Resource string
	}{{"Allow", actions, "*"}}})
	if err != nil {
		return nil, errors.New("bootstrap policy unavailable")
	}
	document, err := policy.Parse(string(data), config.Account)
	if err != nil {
		return nil, errors.New("bootstrap policy unavailable")
	}
	user := &userRecord{User: User{Path: "/", UserName: "bootstrap", UserID: config.BootstrapUserID, ARN: s.userARN("/", "bootstrap"), CreateDate: config.Clock().UTC()}, policies: map[string]savedPolicy{"bootstrap-admin": {string(data), document}}, keys: map[string]*keyRecord{}}
	key := &keyRecord{KeyMetadata: KeyMetadata{UserName: user.UserName, AccessKeyID: config.BootstrapKeyID, Status: "Active", CreateDate: user.CreateDate}, secret: config.BootstrapSecret, userID: user.UserID}
	user.keys[key.AccessKeyID] = key
	s.keys[key.AccessKeyID] = key
	s.users["bootstrap"] = user
	return s, nil
}
func (s *Store) userARN(path, name string) string {
	return "arn:aws:iam::" + s.config.Account + ":user" + path + name
}

// Lookup returns a copy for signing; Execute revalidates this binding under lock.
func (s *Store) Lookup(_ context.Context, id string) (sigv4.Credential, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[id]; session != nil {
		role := s.roles[strings.ToLower(session.roleName)]
		if role == nil || role.RoleID != session.principal.RoleID {
			return sigv4.Credential{}, false
		}
		return sigv4.Credential{Principal: session.principal, Secret: session.secret, Active: true, Temporary: true, TokenHash: session.tokenHash, Expires: session.expires}, true
	}
	key, ok := s.keys[id]
	if !ok {
		return sigv4.Credential{}, false
	}
	user := s.users[strings.ToLower(key.UserName)]
	if user == nil || user.UserID != key.userID {
		return sigv4.Credential{}, false
	}
	return sigv4.Credential{Principal: sigv4.Principal{Account: s.config.Account, UserID: user.UserID, ARN: user.ARN, CredentialID: id, CredentialGeneration: key.generation}, Secret: key.secret, Active: key.Status == "Active"}, true
}

// Execute revalidates credentials, authorization and quotas before audit/commit.
// No network serialization occurs while holding the lock. Audit callbacks receive
// only phase and stable resource ID; the Query boundary owns redacted event construction.
func (s *Store) Execute(ctx context.Context, principal sigv4.Principal, action string, p url.Values, admit func(string, string) bool) (Result, *sigv4.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	empty := Result{}
	actor := s.actor(principal)
	if actor == nil {
		return empty, apiError("UnrecognizedClientException", 403)
	}
	if action == "AssumeRole" || roleAction(action) {
		return s.executeRole(ctx, principal, actor, action, p, admit)
	}
	if err := validate(action, p); err != nil {
		return empty, err
	}
	if ctx.Err() != nil {
		return empty, apiError("RequestExpired", 400)
	}
	name := p.Get("UserName")
	if name == "" && principal.RoleID != "" && action != "ListUsers" {
		return empty, apiError("ValidationError", 400)
	}
	if name == "" {
		name = actor.UserName
	}
	target := s.users[strings.ToLower(name)]
	resource := s.userARN("/", name)
	if action == "ListUsers" {
		resource = "*"
	} else if action == "CreateUser" {
		path := p.Get("Path")
		if path == "" {
			path = "/"
		}
		resource = s.userARN(path, name)
	} else if target != nil {
		resource = target.ARN
	}
	documents := make([]policy.Document, 0, len(actor.policies))
	for _, saved := range actor.policies {
		documents = append(documents, saved.document)
	}
	if !policy.Decision(documents, "iam:"+action, resource) {
		return empty, apiError("AccessDenied", 403)
	}
	if action != "CreateUser" && action != "ListUsers" && target == nil {
		return empty, apiError("NoSuchEntity", 404)
	}
	result, commit, undo, err := s.plan(action, p, name, target)
	if err != nil {
		return empty, err
	}
	auditResource := ""
	if target != nil {
		auditResource = target.UserID
	}
	if result.User != nil {
		auditResource = result.User.UserID
	}
	if commit == nil {
		if !safeAdmit(admit, "result", auditResource) {
			return empty, apiError("InternalFailure", 500)
		}
		return result, nil
	}
	if !safeAdmit(admit, "attempt", auditResource) {
		return empty, apiError("InternalFailure", 500)
	}
	if ctx.Err() != nil {
		return empty, apiError("RequestExpired", 400)
	}
	if s.actor(principal) == nil {
		return empty, apiError("UnrecognizedClientException", 403)
	}
	commit()
	if !safeAdmit(admit, "result", auditResource) {
		undo()
		return empty, apiError("InternalFailure", 500)
	}
	return result, nil
}

type actorRecord struct {
	UserID, UserName, ARN string
	policies              map[string]savedPolicy
}

func (s *Store) actor(principal sigv4.Principal) *actorRecord {
	if principal.RoleID != "" {
		session := s.sessions[principal.CredentialID]
		if session == nil || session.principal != principal || !s.config.Clock().Before(session.expires) {
			return nil
		}
		role := s.roles[strings.ToLower(session.roleName)]
		if role == nil || role.RoleID != principal.RoleID {
			return nil
		}
		return &actorRecord{UserID: principal.UserID, ARN: principal.ARN, policies: role.policies}
	}
	key := s.keys[principal.CredentialID]
	if key == nil || key.Status != "Active" || key.userID != principal.UserID || key.generation != principal.CredentialGeneration || principal.Account != s.config.Account {
		return nil
	}
	actor := s.users[strings.ToLower(key.UserName)]
	if actor == nil || actor.UserID != principal.UserID || actor.ARN != principal.ARN {
		return nil
	}
	return &actorRecord{UserID: actor.UserID, UserName: actor.UserName, ARN: actor.ARN, policies: actor.policies}
}

// CallerIdentity still revalidates a live key, while bypassing action policy denial.
func (s *Store) CallerIdentity(ctx context.Context, principal sigv4.Principal, admit func(string, string) bool) *sigv4.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.actor(principal) == nil {
		return apiError("UnrecognizedClientException", 403)
	}
	if ctx.Err() != nil {
		return apiError("RequestExpired", 400)
	}
	resourceID := principal.UserID
	if principal.RoleID != "" {
		resourceID = principal.RoleID
	}
	if !safeAdmit(admit, "result", resourceID) {
		return apiError("InternalFailure", 500)
	}
	return nil
}

func safeAdmit(admit func(string, string) bool, phase, resourceID string) (accepted bool) {
	defer func() {
		if recover() != nil {
			accepted = false
		}
	}()
	return admit != nil && admit(phase, resourceID)
}
func apiError(code string, status int) *sigv4.Error {
	messages := map[string]string{"UnrecognizedClientException": "The supplied credentials are invalid.", "AccessDenied": "The requested action is not permitted.", "NoSuchEntity": "The requested entity does not exist.", "EntityAlreadyExists": "The entity already exists.", "DeleteConflict": "Remove subordinate keys and policies before deletion.", "LimitExceeded": "A developer identity quota was exceeded.", "MalformedPolicyDocument": "The policy document is malformed or unsupported.", "ValidationError": "A parameter is invalid or unsupported.", "InvalidAction": "The requested action is unsupported.", "InternalFailure": "Identity handling or audit is unavailable.", "RequestExpired": "The request was canceled.", "ExpiredTokenException": "The supplied session has expired."}
	return &sigv4.Error{Code: code, Message: messages[code], Status: status}
}
func validate(action string, p url.Values) *sigv4.Error {
	if !Supported(action) {
		return apiError("InvalidAction", 400)
	}
	for n, v := range p {
		if n == "Action" || n == "Version" {
			continue
		}
		if !FieldSupported(action, n) || len(v) != 1 || v[0] == "" && !(action == "CreateRole" && n == "Description") {
			return apiError("ValidationError", 400)
		}
	}
	required := []string{}
	switch action {
	case "CreateUser", "DeleteUser":
		required = []string{"UserName"}
	case "UpdateAccessKey":
		required = []string{"AccessKeyId", "Status"}
	case "DeleteAccessKey":
		required = []string{"AccessKeyId"}
	case "PutUserPolicy":
		required = []string{"UserName", "PolicyName", "PolicyDocument"}
	case "GetUserPolicy", "DeleteUserPolicy":
		required = []string{"UserName", "PolicyName"}
	case "CreateRole":
		required = []string{"RoleName", "AssumeRolePolicyDocument"}
	case "GetRole", "DeleteRole", "ListRolePolicies":
		required = []string{"RoleName"}
	case "UpdateAssumeRolePolicy":
		required = []string{"RoleName", "PolicyDocument"}
	case "PutRolePolicy":
		required = []string{"RoleName", "PolicyName", "PolicyDocument"}
	case "GetRolePolicy", "DeleteRolePolicy":
		required = []string{"RoleName", "PolicyName"}
	case "AssumeRole":
		required = []string{"RoleArn", "RoleSessionName"}
	case "ListUserPolicies":
		required = []string{"UserName"}
	}
	for _, n := range required {
		if p.Get(n) == "" {
			return apiError("ValidationError", 400)
		}
	}
	// CreateUser uses userNameType; all other supported UserName inputs use
	// existingUserNameType. Admission does not imply that the target exists.
	userNameMax := 128
	if action == "CreateUser" {
		userNameMax = 64
	}
	for n, max := range map[string]int{"UserName": userNameMax, "PolicyName": 128, "RoleName": 64, "RoleSessionName": 64} {
		if v, ok := p[n]; ok && (len(v[0]) > max || !namePattern.MatchString(v[0])) {
			return apiError("ValidationError", 400)
		}
	}
	if v, ok := p["RoleSessionName"]; ok && len(v[0]) < 2 {
		return apiError("ValidationError", 400)
	}
	if v, ok := p["ExternalId"]; ok && !policy.ExternalID(v[0]) {
		return apiError("ValidationError", 400)
	}
	if v, ok := p["Description"]; ok {
		if len([]rune(v[0])) > 1000 {
			return apiError("ValidationError", 400)
		}
		for _, c := range v[0] {
			if c != '\t' && c != '\n' && c != '\r' && (c < 0x20 || c > 0xff) {
				return apiError("ValidationError", 400)
			}
		}
	}
	for _, n := range []string{"MaxSessionDuration", "DurationSeconds"} {
		if v, ok := p[n]; ok {
			size, err := strconv.Atoi(v[0])
			min := 900
			if n == "MaxSessionDuration" {
				min = 3600
			}
			if err != nil || size < min || size > 43200 {
				return apiError("ValidationError", 400)
			}
		}
	}
	if v, ok := p["AccessKeyId"]; ok && (len(v[0]) < 16 || len(v[0]) > 128 || !keyPattern.MatchString(v[0])) {
		return apiError("ValidationError", 400)
	}
	if v, ok := p["Status"]; ok && v[0] != "Active" && v[0] != "Inactive" {
		return apiError("ValidationError", 400)
	}
	for _, n := range []string{"Path", "PathPrefix"} {
		if v, ok := p[n]; ok && !validPath(v[0], n == "PathPrefix") {
			return apiError("ValidationError", 400)
		}
	}
	if v, ok := p["MaxItems"]; ok {
		size, err := strconv.Atoi(v[0])
		if err != nil || size < 1 || size > 1000 {
			return apiError("ValidationError", 400)
		}
	}
	if v, ok := p["Marker"]; ok {
		if len(v[0]) > 320 {
			return apiError("ValidationError", 400)
		}
		for _, c := range v[0] {
			if c < 0x20 || c > 0xff {
				return apiError("ValidationError", 400)
			}
		}
	}
	return nil
}
func validPath(value string, prefix bool) bool {
	if len(value) < 1 || len(value) > 512 || value[0] != '/' || (!prefix && value[len(value)-1] != '/') {
		return false
	}
	max := rune(0x7e)
	if prefix {
		max = 0x7f
	}
	for _, c := range value {
		if c < 0x21 || c > max {
			return false
		}
	}
	return true
}

// Stable IDs combine random bits with a never-reused process allocation sequence.
// Sequence gaps on aborted allocations are intentional; IDs are not credentials.
func (s *Store) stableID(prefix string) (string, error) {
	var raw [11]byte
	if _, err := io.ReadFull(s.config.Random, raw[:]); err != nil {
		return "", err
	}
	if s.generation == ^uint64(0) {
		return "", errors.New("allocation sequence exhausted")
	}
	s.generation++
	binary.BigEndian.PutUint64(raw[:8], s.generation)
	id := prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])[:17]
	if id == s.config.BootstrapUserID {
		return "", errors.New("reserved identity collision")
	}
	return id, nil
}
func (s *Store) randomName(prefix string, bytes, chars int) (string, error) {
	data := make([]byte, bytes)
	if _, err := io.ReadFull(s.config.Random, data); err != nil {
		return "", err
	}
	return prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data)[:chars], nil
}

func (s *Store) plan(action string, p url.Values, name string, target *userRecord) (Result, func(), func(), *sigv4.Error) {
	result := Result{}
	var commit, undo func()
	fail := func(code string, status int) (Result, func(), func(), *sigv4.Error) {
		return Result{}, nil, nil, apiError(code, status)
	}
	switch action {
	case "CreateUser":
		if s.users[strings.ToLower(name)] != nil {
			return fail("EntityAlreadyExists", 409)
		}
		if len(s.users) >= MaxUsers {
			return fail("LimitExceeded", 409)
		}
		id, err := s.stableID("AIDA")
		if err != nil {
			return fail("InternalFailure", 500)
		}
		for _, u := range s.users {
			if u.UserID == id {
				return fail("InternalFailure", 500)
			}
		}
		path := p.Get("Path")
		if path == "" {
			path = "/"
		}
		user := &userRecord{User: User{Path: path, UserName: name, UserID: id, ARN: s.userARN(path, name), CreateDate: s.config.Clock().UTC()}, policies: map[string]savedPolicy{}, keys: map[string]*keyRecord{}}
		copyUser := user.User
		result.User = &copyUser
		index := strings.ToLower(name)
		commit = func() { s.users[index] = user }
		undo = func() { delete(s.users, index) }
	case "GetUser":
		copyUser := target.User
		result.User = &copyUser
	case "DeleteUser":
		if len(target.keys) != 0 || len(target.policies) != 0 {
			return fail("DeleteConflict", 409)
		}
		index := strings.ToLower(name)
		commit = func() { delete(s.users, index) }
		undo = func() { s.users[index] = target }
	case "CreateAccessKey":
		if len(target.keys) >= MaxKeys {
			return fail("LimitExceeded", 409)
		}
		id, err := s.randomName("AKIA", 10, 16)
		if err != nil || s.keys[id] != nil {
			return fail("InternalFailure", 500)
		}
		var raw [30]byte
		if _, err := io.ReadFull(s.config.Random, raw[:]); err != nil {
			return fail("InternalFailure", 500)
		}
		if s.generation == ^uint64(0) {
			return fail("InternalFailure", 500)
		}
		s.generation++
		key := &keyRecord{generation: s.generation, KeyMetadata: KeyMetadata{UserName: target.UserName, AccessKeyID: id, Status: "Active", CreateDate: s.config.Clock().UTC()}, secret: base64.StdEncoding.EncodeToString(raw[:]), userID: target.UserID}
		result.Key = &AccessKey{KeyMetadata: key.KeyMetadata, Secret: key.secret}
		commit = func() { target.keys[id] = key; s.keys[id] = key }
		undo = func() { delete(target.keys, id); delete(s.keys, id) }
	case "UpdateAccessKey", "DeleteAccessKey":
		id := p.Get("AccessKeyId")
		key := target.keys[id]
		if key == nil {
			return fail("NoSuchEntity", 404)
		}
		if action == "UpdateAccessKey" {
			old := key.Status
			commit = func() { key.Status = p.Get("Status") }
			undo = func() { key.Status = old }
		} else {
			commit = func() { delete(target.keys, id); delete(s.keys, id) }
			undo = func() { target.keys[id] = key; s.keys[id] = key }
		}
	case "PutUserPolicy":
		text := p.Get("PolicyDocument")
		document, err := policy.Parse(text, s.config.Account)
		if err != nil {
			return fail("MalformedPolicyDocument", 400)
		}
		policyName := p.Get("PolicyName")
		old, exists := target.policies[policyName]
		if !exists && len(target.policies) >= MaxPolicies {
			return fail("LimitExceeded", 409)
		}
		size := document.Size
		for n, pol := range target.policies {
			if n != policyName {
				size += pol.document.Size
			}
		}
		if size > MaxUserPolicySize {
			return fail("LimitExceeded", 409)
		}
		commit = func() { target.policies[policyName] = savedPolicy{text, document} }
		undo = func() {
			if exists {
				target.policies[policyName] = old
			} else {
				delete(target.policies, policyName)
			}
		}
	case "GetUserPolicy":
		saved, exists := target.policies[p.Get("PolicyName")]
		if !exists {
			return fail("NoSuchEntity", 404)
		}
		result.UserName, result.PolicyName, result.PolicyDocument = target.UserName, p.Get("PolicyName"), strings.ReplaceAll(url.QueryEscape(saved.text), "+", "%20")
	case "DeleteUserPolicy":
		policyName := p.Get("PolicyName")
		old, exists := target.policies[policyName]
		if !exists {
			return fail("NoSuchEntity", 404)
		}
		commit = func() { delete(target.policies, policyName) }
		undo = func() { target.policies[policyName] = old }
	case "ListUsers", "ListAccessKeys", "ListUserPolicies":
		pageSize := 100
		if p.Get("MaxItems") != "" {
			pageSize, _ = strconv.Atoi(p.Get("MaxItems"))
		}
		prefix := p.Get("PathPrefix")
		if action == "ListUsers" && prefix == "" {
			prefix = "/"
		}
		targetID := ""
		if target != nil && action != "ListUsers" {
			targetID = target.UserID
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
		switch action {
		case "ListUsers":
			for _, u := range s.users {
				if strings.HasPrefix(u.Path, prefix) && u.UserName > cursor {
					names = append(names, u.UserName)
				}
			}
		case "ListAccessKeys":
			for id := range target.keys {
				if id > cursor {
					names = append(names, id)
				}
			}
		case "ListUserPolicies":
			for n := range target.policies {
				if n > cursor {
					names = append(names, n)
				}
			}
		}
		sort.Strings(names)
		if len(names) > pageSize {
			names = names[:pageSize]
			result.IsTruncated = true
			result.Marker = s.encodeMarker(names[len(names)-1], binding)
		}
		switch action {
		case "ListUsers":
			for _, n := range names {
				result.Users = append(result.Users, s.users[strings.ToLower(n)].User)
			}
		case "ListAccessKeys":
			for _, n := range names {
				result.Keys = append(result.Keys, target.keys[n].KeyMetadata)
			}
		case "ListUserPolicies":
			result.PolicyNames = names
		}
	}
	return result, commit, undo, nil
}
func (s *Store) encodeMarker(cursor string, binding [32]byte) string {
	data := append([]byte{1}, binding[:]...)
	data = append(data, []byte(cursor)...)
	mac := hmac.New(sha256.New, s.markerKey[:])
	_, _ = mac.Write(data)
	return base64.RawURLEncoding.EncodeToString(append(data, mac.Sum(nil)...))
}
func (s *Store) decodeMarker(value string, binding [32]byte) (string, bool) {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(data) < 66 || data[0] != 1 {
		return "", false
	}
	payload, tag := data[:len(data)-32], data[len(data)-32:]
	mac := hmac.New(sha256.New, s.markerKey[:])
	_, _ = mac.Write(payload)
	if !hmac.Equal(tag, mac.Sum(nil)) || !hmac.Equal(payload[1:33], binding[:]) {
		return "", false
	}
	return string(payload[33:]), true
}
