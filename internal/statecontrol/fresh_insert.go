// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/policy"
)

func (c *Control) freshInsert(ctx context.Context, sql string, args ...any) error {
	work, e := c.nextDependency(ctx)
	if e != nil || c.refreshTimeouts(work) != nil {
		return ErrRejected
	}
	tag, e := c.session.exec(work, sql, args...)
	if e != nil || tag != "INSERT 0 1" || !live(work) || !live(ctx) || c.session.closed() || c.session.status() != 'T' {
		return ErrRejected
	}
	return nil
}
func (c *Control) insertFresh(ctx context.Context, in FreshState) error {
	env, account := c.binding.Environment[:], c.binding.Account[:]
	arn := "arn:aws:iam::" + string(account) + ":user/bootstrap"
	doc, e := policy.Parse(freshBootstrapPolicy, string(account))
	if e != nil || doc.Size < 1 || doc.Size > 2048 {
		return ErrRejected
	}
	type step struct {
		sql  string
		args []any
	}
	steps := []step{
		{freshObjectSQL, []any{env, account, in.UserID, int32(1), int32(1), freshGeneration(in.UserGeneration), nil, arn}},
		{freshObjectSQL, []any{env, account, in.AccessKeyID, int32(3), int32(2), freshGeneration(in.KeyGeneration), in.Signing.Context.Record[:], nil}},
		{freshUserSQL, []any{env, account, in.UserID, in.Created.Seconds, in.Created.Nanoseconds}},
		{freshPolicySQL, []any{env, account, in.UserID, []byte(freshBootstrapPolicy), int32(doc.Size)}},
		{freshAccessMetadataSQL, []any{env, account, in.AccessKeyID, in.UserID, in.Created.Seconds, in.Created.Nanoseconds}},
		{freshSigningSQL, []any{env, account, in.AccessKeyID, in.Signing.Context.Record[:], in.Key.ID[:], in.Signing.Bytes}},
	}
	for _, row := range in.EndpointLifetimes {
		steps = append(steps, step{freshEndpointLifetimeSQL, []any{env, account, row.RecordID[:], int32(row.Purpose), int32(row.Slot)}})
	}
	for _, row := range in.Certificates {
		steps = append(steps, step{freshCertificateSQL, []any{env, account, row.RecordID[:], int32(row.Purpose), row.IssuerID[:], row.DER, row.Digest[:], row.Serial[:], row.Issued.Seconds, row.Issued.Nanoseconds, row.NotBeforeSeconds, row.NotAfterSeconds}})
	}
	for _, row := range in.EndpointSecrets {
		steps = append(steps, step{freshEndpointEnvelopeSQL, []any{env, account, row.RecordID[:], int32(row.Purpose), row.WrappingKeyID[:], row.Envelope}})
	}
	steps = append(steps, step{freshActiveSQL, []any{env, account, in.Active.CA[:], in.Active.Leaf[:], in.Active.Cursor[:]}}, step{freshAccountSQL, []any{env, account, in.UserID, in.Key.ID[:], freshGeneration(in.AllocationFloor)}})
	var size int64
	for _, row := range in.Audit {
		n := len(row.Canonical)
		if n < 1 || n > 2048 {
			return ErrRejected
		}
		size += int64(n)
		steps = append(steps, step{freshAuditSQL, []any{env, account, freshGeneration(row.Sequence), row.EventID[:], row.Canonical, int32(n)}})
	}
	steps = append(steps, step{freshExportSQL, []any{env, account, freshGeneration(2), freshGeneration(0), size}})
	for _, step := range steps {
		if c.freshInsert(ctx, step.sql, step.args...) != nil {
			return ErrRejected
		}
	}
	return nil
}
