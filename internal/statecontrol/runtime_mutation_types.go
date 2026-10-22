// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import "github.com/gonz0w/aervium-core/internal/durableaudit"

const (
	RoleTrustDocument uint16 = iota + 1
	UserPolicyDocument
	RolePolicyDocument
)

// Documents are request-local original submitted bytes, never a restart cache or
// authorization proof. The fixed parent selects immutable IDs after policy allow.
type DocumentQuery struct {
	Kind                uint16
	OwnerID, PolicyName string
}
type PublicDocument struct {
	Query DocumentQuery
	Raw   string
}

const MaxPublicDocuments = 100
const MaxPublicDocumentBytes = 262144
const MaxPublicDocumentsBytes = 32 * 1024 * 1024

// Only the bound action's exact input fields are admitted. No SQL, storage slot,
// source connection, authorization flag, key or plaintext signing secret enters.
type MutationInput struct {
	ActorID, ActorCredentialID        string
	TargetID, Name, Path              string
	Description                       *string
	MaxSessionSeconds                 uint32
	PolicyName, Document              string
	CredentialID, Status, SessionName string
	DurationSeconds                   uint32
}
type AllocationProposal struct {
	PublicID        string
	Generation      uint64
	SecretRecordID  [16]byte
	Issued, Expires UTC
	TokenHash       [32]byte
}
type MutationCompletion struct {
	Time     UTC
	Envelope []byte
	Records  [2]durableaudit.Record
}

// MutationError is a fixed public business rejection before durable DML. The
// original transaction remains held solely for its one result-audit completion.
// It is not cleanup, retry, authentication or native admission authority.
type MutationError struct{ Code string }

func (e *MutationError) Error() string {
	if e == nil {
		return "mutation rejected"
	}
	return e.Code
}
func (MutationInput) String() string          { return "[IAM mutation input redacted]" }
func (v MutationInput) GoString() string      { return v.String() }
func (AllocationProposal) String() string     { return "[allocation proposal redacted]" }
func (v AllocationProposal) GoString() string { return v.String() }
func (MutationCompletion) String() string     { return "[mutation completion redacted]" }
func (v MutationCompletion) GoString() string { return v.String() }
func (PublicDocument) String() string         { return "[public document redacted]" }
func (v PublicDocument) GoString() string     { return v.String() }
func ValidMutationError(code string) bool {
	switch code {
	case "NoSuchEntity", "EntityAlreadyExists", "LimitExceeded", "DeleteConflict", "MalformedPolicyDocument", "ValidationError", "InternalFailure", "UnrecognizedClientException", "ExpiredTokenException":
		return true
	}
	return false
}
func IAMOperation(action string) (mutation, ok bool) {
	switch action {
	case "CreateUser", "DeleteUser", "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "DeleteUserPolicy", "CreateRole", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "DeleteRolePolicy", "AssumeRole":
		return true, true
	case "GetUser", "ListUsers", "ListAccessKeys", "GetUserPolicy", "ListUserPolicies", "GetRole", "ListRoles", "GetRolePolicy", "ListRolePolicies":
		return false, true
	}
	return false, false
}

func ValidDocumentQueries(q []DocumentQuery) bool {
	if len(q) < 1 || len(q) > MaxPublicDocuments {
		return false
	}
	seen := map[DocumentQuery]bool{}
	for _, v := range q {
		if seen[v] || len(v.OwnerID) != 21 || v.Kind < RoleTrustDocument || v.Kind > RolePolicyDocument || v.Kind == RoleTrustDocument && v.PolicyName != "" || v.Kind != RoleTrustDocument && !nameOK(v.PolicyName, 1, 128) {
			return false
		}
		seen[v] = true
	}
	return true
}
func MutationShape(v MutationInput) bool {
	return len(v.ActorID) <= 21 && len(v.ActorCredentialID) <= 20 && len(v.TargetID) <= 21 && len(v.Name) <= 128 && len(v.Path) <= 512 && (v.Description == nil || len(*v.Description) <= 2000) && len(v.PolicyName) <= 128 && len(v.Document) <= 262144 && len(v.CredentialID) <= 128 && len(v.Status) <= 8 && len(v.SessionName) <= 64
}
