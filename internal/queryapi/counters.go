// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"math"
	"sync"
	"time"
)

// Counters contains only fixed labels and aggregates, never request values.
// It counts completed Query handler calls, not audit phases or health polls.
type Counters struct {
	Requests     uint64            `json:"requests_total"`
	Succeeded    uint64            `json:"succeeded_total"`
	Rejected     uint64            `json:"rejected_total"`
	QuotaDenials uint64            `json:"quota_denials_total"`
	Actions      map[string]uint64 `json:"actions"`
	Rejections   map[string]uint64 `json:"rejections"`
	Latency      Latency           `json:"latency_us"`
}

type Latency struct {
	Count   uint64          `json:"count"`
	Total   uint64          `json:"total"`
	Max     uint64          `json:"max"`
	Buckets []LatencyBucket `json:"buckets"`
}

// Buckets are disjoint; -1 denotes the final, unbounded upper limit.
type LatencyBucket struct {
	UpperBound int64  `json:"upper_bound_us"`
	Count      uint64 `json:"count"`
}

type counterState struct {
	mu    sync.Mutex
	value Counters
}

func newCounters(service string) *counterState {
	c := &counterState{value: Counters{Actions: map[string]uint64{"unknown": 0, "unsupported": 0}, Rejections: map[string]uint64{}}}
	actions := []string{"GetCallerIdentity", "AssumeRole"}
	if service == "iam" {
		actions = []string{"CreateUser", "GetUser", "ListUsers", "DeleteUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "GetUserPolicy", "ListUserPolicies", "DeleteUserPolicy", "CreateRole", "GetRole", "ListRoles", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "GetRolePolicy", "ListRolePolicies", "DeleteRolePolicy"}
	}
	for _, action := range actions {
		c.value.Actions[action] = 0
	}
	for _, category := range []string{"authentication", "authorization", "validation", "unsupported", "conflict", "quota", "cancellation", "capacity", "internal"} {
		c.value.Rejections[category] = 0
	}
	for _, limit := range []int64{1000, 5000, 10000, 50000, 100000, 1000000, -1} {
		c.value.Latency.Buckets = append(c.value.Latency.Buckets, LatencyBucket{UpperBound: limit})
	}
	return c
}

func addCounter(value, delta uint64) uint64 {
	if delta > math.MaxUint64-value {
		return math.MaxUint64
	}
	return value + delta
}

func rejectionCategory(code string) string {
	switch code {
	case "MissingAuthenticationToken", "IncompleteSignature", "SignatureDoesNotMatch", "UnrecognizedClientException", "ExpiredTokenException", "InvalidClientTokenId":
		return "authentication"
	case "AccessDenied":
		return "authorization"
	case "InvalidParameterValue", "ValidationError", "InvalidQueryParameter", "MissingAction", "MissingParameter", "MalformedPolicyDocument":
		return "validation"
	case "InvalidAction":
		return "unsupported"
	case "NoSuchEntity", "EntityAlreadyExists", "DeleteConflict":
		return "conflict"
	case "LimitExceeded":
		return "quota"
	case "RequestExpired":
		return "cancellation"
	case "ServiceUnavailable":
		return "capacity"
	default:
		return "internal"
	}
}

func (c *counterState) observe(action, code string, elapsed time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := &c.value
	v.Requests = addCounter(v.Requests, 1)
	if _, ok := v.Actions[action]; !ok {
		action = "unknown"
	}
	v.Actions[action] = addCounter(v.Actions[action], 1)
	if code == "" {
		v.Succeeded = addCounter(v.Succeeded, 1)
	} else {
		v.Rejected = addCounter(v.Rejected, 1)
		category := rejectionCategory(code)
		v.Rejections[category] = addCounter(v.Rejections[category], 1)
		if category == "quota" {
			v.QuotaDenials = addCounter(v.QuotaDenials, 1)
		}
	}
	micros := elapsed.Microseconds()
	if micros < 0 {
		micros = 0
	}
	v.Latency.Count = addCounter(v.Latency.Count, 1)
	v.Latency.Total = addCounter(v.Latency.Total, uint64(micros))
	if uint64(micros) > v.Latency.Max {
		v.Latency.Max = uint64(micros)
	}
	for i := range v.Latency.Buckets {
		bucket := &v.Latency.Buckets[i]
		if bucket.UpperBound < 0 || micros <= bucket.UpperBound {
			bucket.Count = addCounter(bucket.Count, 1)
			break
		}
	}
}

// Snapshot returns an independent copy without retaining an operation lock.
func (h *Handler) Snapshot() Counters {
	c := h.counters
	c.mu.Lock()
	defer c.mu.Unlock()
	copy := c.value
	copy.Actions = make(map[string]uint64, len(c.value.Actions))
	for key, value := range c.value.Actions {
		copy.Actions[key] = value
	}
	copy.Rejections = make(map[string]uint64, len(c.value.Rejections))
	for key, value := range c.value.Rejections {
		copy.Rejections[key] = value
	}
	copy.Latency.Buckets = append([]LatencyBucket(nil), c.value.Latency.Buckets...)
	return copy
}
