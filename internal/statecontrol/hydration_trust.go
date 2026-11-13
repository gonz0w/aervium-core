// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/gonz0w/aervium-core/internal/policy"
)

type bindingPosition struct{ statement, principal uint64 }
type savedBinding struct {
	arn, id string
	root    bool
}

func (h *hydration) trust(ctx context.Context, role string, raw []byte) (policy.TrustDocument, error) {
	positions := make(map[bindingPosition]savedBinding)
	resolved := make(map[string]string)
	var cursor uint64
	for {
		rows, e := h.c.read(ctx, qBindings, 'T', h.args(role, int32(cursor))...)
		if e != nil {
			return policy.TrustDocument{}, e
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			st, a := decimal(r[4], 63)
			pr, b := decimal(r[5], 2047)
			slot, c := decimal(r[6], 2048)
			pos := bindingPosition{st, pr}
			arn, id := string(r[7]), string(r[9])
			root := string(r[8]) == "t"
			if !h.c.bound(r) || string(r[2]) != role || string(r[3]) != "2" || string(r[10]) != "1" || !a || !b || !c || slot <= cursor || len(positions) >= 2048 || (string(r[8]) != "t" && string(r[8]) != "f") {
				return policy.TrustDocument{}, ErrRejected
			}
			if _, exists := positions[pos]; exists {
				return policy.TrustDocument{}, ErrRejected
			}
			if root {
				if r[9] != nil || arn != "arn:aws:iam::"+string(h.c.binding.Account[:])+":root" {
					return policy.TrustDocument{}, ErrRejected
				}
			} else {
				l, ok := h.objects[id]
				if !ok || l.kind != 1 || sha256.Sum256([]byte(arn)) != l.arn {
					return policy.TrustDocument{}, ErrRejected
				}
				if prev, ok := resolved[arn]; ok && prev != id {
					return policy.TrustDocument{}, ErrRejected
				}
				resolved[arn] = id
			}
			positions[pos] = savedBinding{arn, id, root}
			cursor = slot
			h.bindings++
		}
	}
	doc, e := policy.ParseTrust(string(raw), string(h.c.binding.Account[:]), func(arn string) (string, bool) { id, ok := resolved[arn]; return id, ok })
	if e != nil {
		return policy.TrustDocument{}, ErrRejected
	}
	// Only after the strict existing parser accepts the complete grammar, extract
	// original source array positions. Compiled policy IDs are never rebound by a
	// current live name lookup (deleted users and later name reuse remain distinct).
	var root struct{ Statement json.RawMessage }
	if json.Unmarshal(raw, &root) != nil {
		return policy.TrustDocument{}, ErrRejected
	}
	var statements []json.RawMessage
	if len(root.Statement) > 0 && root.Statement[0] == '[' {
		if json.Unmarshal(root.Statement, &statements) != nil {
			return policy.TrustDocument{}, ErrRejected
		}
	} else {
		statements = []json.RawMessage{root.Statement}
	}
	count := 0
	for si, rawStatement := range statements {
		var statement struct{ Principal struct{ AWS json.RawMessage } }
		if json.Unmarshal(rawStatement, &statement) != nil {
			return policy.TrustDocument{}, ErrRejected
		}
		var principals []string
		if len(statement.Principal.AWS) > 0 && statement.Principal.AWS[0] == '[' {
			if json.Unmarshal(statement.Principal.AWS, &principals) != nil {
				return policy.TrustDocument{}, ErrRejected
			}
		} else {
			var s string
			if json.Unmarshal(statement.Principal.AWS, &s) != nil {
				return policy.TrustDocument{}, ErrRejected
			}
			principals = []string{s}
		}
		for pi, arn := range principals {
			b, found := positions[bindingPosition{uint64(si), uint64(pi)}]
			if !found || b.arn != arn || b.root != doc.Statements[si].Principals[pi].Root || b.id != doc.Statements[si].Principals[pi].UserID {
				return policy.TrustDocument{}, ErrRejected
			}
			count++
		}
	}
	if count != len(positions) || count == 0 {
		return policy.TrustDocument{}, ErrRejected
	}
	return doc, nil
}
