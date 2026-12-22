// SPDX-License-Identifier: BSD-3-Clause
// Package durableaudit validates detached stored audit bytes. It grants no
// database, principal, clock, commit, export or live owner authority.
package durableaudit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
)

const MaxRecordBytes = 2048

var ErrAudit = errors.New("durable audit rejected")

type Binding struct {
	Environment [16]byte
	Account     string
}
type UTC struct {
	Seconds     int64
	Nanoseconds int32
}
type Record struct {
	Binding                                                       Binding
	EventID, RequestID                                            [16]byte
	Sequence                                                      uint64
	Time                                                          UTC
	Service, Action, PrincipalID, Result, Code, ResourceID, Phase string
	LatencyUS                                                     uint64
}

func (Record) String() string     { return "[durable audit redacted]" }
func (r Record) GoString() string { return r.String() }
func ValidBinding(b Binding) bool {
	if b.Environment == ([16]byte{}) || len(b.Account) != 12 {
		return false
	}
	for _, c := range []byte(b.Account) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func objectID(s string) bool {
	if s == "" {
		return true
	}
	if len(s) != 21 || s[:4] != "AIDA" && s[:4] != "AROA" {
		return false
	}
	for _, c := range []byte(s[4:]) {
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// true denotes a state-changing action, false a read/sentinel. Fixed literals
// deliberately do not consult caller action strings or developer diagnostics.
func mutation(service, action string) (bool, bool) {
	switch service {
	case "iam":
		switch action {
		case "CreateUser", "DeleteUser", "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "DeleteUserPolicy", "CreateRole", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "DeleteRolePolicy":
			return true, true
		case "GetUser", "ListUsers", "ListAccessKeys", "GetUserPolicy", "ListUserPolicies", "GetRole", "ListRoles", "GetRolePolicy", "ListRolePolicies", "unknown", "unsupported":
			return false, true
		}
	case "sts":
		switch action {
		case "AssumeRole":
			return true, true
		case "GetCallerIdentity", "unknown", "unsupported":
			return false, true
		}
	case "operator":
		switch action {
		case "Provision", "Restore", "RotateWrappingKey", "Migrate":
			return true, true
		}
	}
	return false, false
}

// RequiresAttempt reports whether a validated record must follow a mutation
// attempt in the full history. A detached prefix may omit that predecessor.
func (r Record) RequiresAttempt() bool {
	m, _ := mutation(r.Service, r.Action)
	return m && r.Result == "success"
}

func code(s string) bool {
	switch s {
	case "AccessDenied", "DeleteConflict", "EntityAlreadyExists", "ExpiredTokenException", "IncompleteSignature", "InternalFailure", "InvalidAction", "InvalidParameterValue", "InvalidQueryParameter", "LimitExceeded", "MalformedPolicyDocument", "MissingAction", "MissingAuthenticationToken", "MissingParameter", "NoSuchEntity", "RequestExpired", "ServiceUnavailable", "SignatureDoesNotMatch", "UnrecognizedClientException", "ValidationError":
		return true
	}
	return false
}
func valid(r Record) bool {
	m, ok := mutation(r.Service, r.Action)
	if !ok || !ValidBinding(r.Binding) || r.EventID == ([16]byte{}) || r.RequestID == ([16]byte{}) || r.Sequence == 0 || r.Time.Seconds < 0 || r.Time.Seconds > 253402300799 || r.Time.Nanoseconds < 0 || r.Time.Nanoseconds > 999999999 || r.LatencyUS > math.MaxInt64 || !objectID(r.PrincipalID) || !objectID(r.ResourceID) {
		return false
	}
	if r.Service == "operator" && (r.PrincipalID != "" || r.ResourceID != "") {
		return false
	}
	if r.Phase == "attempt" {
		if !m || r.Result != "attempt" || r.Code != "" {
			return false
		}
	} else if r.Phase != "result" || !(r.Result == "success" && r.Code == "" || r.Result == "error" && code(r.Code)) {
		return false
	}
	if r.Action == "unknown" || r.Action == "unsupported" {
		want := "MissingAction"
		if r.Action == "unsupported" {
			want = "InvalidAction"
		}
		if r.Phase != "result" || r.Result != "error" || r.Code != want {
			return false
		}
	}
	return true
}

type wireRecord struct {
	Format      string `json:"format"`
	Version     int    `json:"version"`
	Environment string `json:"environment_id"`
	EventID     string `json:"event_id"`
	Sequence    string `json:"sequence"`
	Seconds     string `json:"time_seconds"`
	Nanoseconds string `json:"time_nanoseconds"`
	RequestID   string `json:"request_id"`
	Service     string `json:"service"`
	Action      string `json:"action"`
	Account     string `json:"account"`
	PrincipalID string `json:"principal_id"`
	Result      string `json:"result"`
	Code        string `json:"code"`
	ResourceID  string `json:"resource_id"`
	Phase       string `json:"phase"`
	Latency     string `json:"latency_us"`
}

func Encode(r Record) ([]byte, error) {
	if !valid(r) {
		return nil, ErrAudit
	}
	nano := strconv.FormatInt(int64(r.Time.Nanoseconds), 10)
	nano = "000000000"[:9-len(nano)] + nano
	w := wireRecord{"aervium-audit", 1, hex.EncodeToString(r.Binding.Environment[:]), hex.EncodeToString(r.EventID[:]), strconv.FormatUint(r.Sequence, 10), strconv.FormatInt(r.Time.Seconds, 10), nano, hex.EncodeToString(r.RequestID[:]), r.Service, r.Action, r.Binding.Account, r.PrincipalID, r.Result, r.Code, r.ResourceID, r.Phase, strconv.FormatUint(r.LatencyUS, 10)}
	b, e := json.Marshal(w)
	if e != nil || len(b)+1 > MaxRecordBytes {
		return nil, ErrAudit
	}
	return append(b, '\n'), nil
}
func id(s string) ([16]byte, bool) {
	var v [16]byte
	if len(s) != 32 {
		return v, false
	}
	b, e := hex.DecodeString(s)
	if e != nil || hex.EncodeToString(b) != s {
		return v, false
	}
	copy(v[:], b)
	return v, v != ([16]byte{})
}
func number(s string, max uint64) (uint64, bool) {
	if s == "" || len(s) > 20 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for _, b := range []byte(s) {
		if b < '0' || b > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseUint(s, 10, 64)
	return n, e == nil && n <= max
}
func Parse(b []byte) (Record, error) {
	var r Record
	if len(b) < 1 || len(b) > MaxRecordBytes {
		return r, ErrAudit
	}
	var w wireRecord
	if json.Unmarshal(b, &w) != nil || w.Format != "aervium-audit" || w.Version != 1 {
		return r, ErrAudit
	}
	var ok bool
	r.Binding.Environment, ok = id(w.Environment)
	if !ok {
		return Record{}, ErrAudit
	}
	r.Binding.Account = w.Account
	r.EventID, ok = id(w.EventID)
	if !ok {
		return Record{}, ErrAudit
	}
	r.RequestID, ok = id(w.RequestID)
	if !ok {
		return Record{}, ErrAudit
	}
	r.Sequence, ok = number(w.Sequence, math.MaxUint64)
	if !ok {
		return Record{}, ErrAudit
	}
	sec, ok := number(w.Seconds, 253402300799)
	if !ok || sec > 253402300799 {
		return Record{}, ErrAudit
	}
	if len(w.Nanoseconds) != 9 {
		return Record{}, ErrAudit
	}
	for _, c := range []byte(w.Nanoseconds) {
		if c < '0' || c > '9' {
			return Record{}, ErrAudit
		}
	}
	nano, e := strconv.ParseInt(w.Nanoseconds, 10, 32)
	if e != nil || nano < 0 || nano > 999999999 {
		return Record{}, ErrAudit
	}
	r.Time = UTC{int64(sec), int32(nano)}
	r.LatencyUS, ok = number(w.Latency, math.MaxInt64)
	if !ok {
		return Record{}, ErrAudit
	}
	r.Service, r.Action, r.PrincipalID, r.Result, r.Code, r.ResourceID, r.Phase = w.Service, w.Action, w.PrincipalID, w.Result, w.Code, w.ResourceID, w.Phase
	canonical, e := Encode(r)
	if e != nil || !bytes.Equal(b, canonical) {
		return Record{}, ErrAudit
	}
	return r, nil
}
