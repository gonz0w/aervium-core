// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

func (c *Control) mutationExec(sql, expected string, args ...any) error {
	work, e := c.nextDependency(c.ctx)
	if e != nil || c.refreshTimeouts(work) != nil {
		return ErrRejected
	}
	tag, e := c.session.exec(work, sql, args...)
	if e != nil || tag != expected || c.session.status() != 'T' || !live(work) || !c.readLive() {
		return ErrRejected
	}
	return nil
}
func (c *Control) mutationRemove(q querySpec, want uint64, args ...any) error {
	rows, e := c.read(c.ctx, q, 'T', args...)
	if e != nil || len(rows) != 1 {
		return ErrRejected
	}
	n, ok := decimal(rows[0][0], 409600)
	if !ok || n != want {
		return ErrRejected
	}
	return nil
}
func (c *Control) applyMutation(p *mutationPlan, proposal *AllocationProposal, envelope []byte) error {
	r := c.runtimeRead
	h := r.snapshot
	env, account := c.binding.Environment[:], c.binding.Account[:]
	input := p.input
	if p.kind < 1 || p.kind > 4 || p.historySlot > 65536 || input.MaxSessionSeconds > 43200 || p.document.Size < 0 || p.document.Size > 10240 || p.trust.Size < 0 || p.trust.Size > 2048 {
		return ErrRejected
	}
	insert := func(sql string, args ...any) error { return c.mutationExec(sql, "INSERT 0 1", args...) }
	update := func(sql string, args ...any) error { return c.mutationExec(sql, "UPDATE 1", args...) }
	remove := func(sql string, args ...any) error { return c.mutationExec(sql, "DELETE 1", args...) }
	if p.historySlot != 0 {
		if proposal == nil || proposal.Generation <= h.state.Control.AllocationFloor {
			return ErrRejected
		}
		var secret, arn any
		if p.kind <= 2 {
			category := "user"
			if p.kind == 2 {
				category = "role"
			}
			arn = "arn:aws:iam::" + string(account) + ":" + category + input.Path + input.Name
		} else {
			secret = proposal.SecretRecordID[:]
		}
		if insert(freshObjectSQL, env, account, proposal.PublicID, int32(p.kind), int32(p.historySlot), freshGeneration(proposal.Generation), secret, arn) != nil {
			return ErrRejected
		}
		if update(mutationFloorSQL, env, account, freshGeneration(proposal.Generation), freshGeneration(h.state.Control.AllocationFloor)) != nil {
			return ErrRejected
		}
	}
	switch r.action {
	case "CreateUser":
		return insert(mutationUserSQL, env, account, proposal.PublicID, int32(p.slot), input.Name, input.Path, proposal.Issued.Seconds, proposal.Issued.Nanoseconds)
	case "CreateRole":
		var description any
		if input.Description != nil {
			description = *input.Description
		}
		if insert(mutationRoleSQL, env, account, proposal.PublicID, int32(p.slot), input.Name, input.Path, proposal.Issued.Seconds, proposal.Issued.Nanoseconds, description, int32(input.MaxSessionSeconds), []byte(input.Document), int32(p.trust.Size)) != nil {
			return ErrRejected
		}
		return c.insertMutationBindings(proposal.PublicID, p.bindings)
	case "DeleteUser":
		return remove(mutationDeletePrincipalSQL, env, account, input.TargetID, int32(1))
	case "DeleteRole":
		if c.mutationRemove(qMutationDeleteRoleSecrets, p.roleSessions, env, account, input.TargetID) != nil || c.mutationRemove(qMutationDeleteRoleSessions, p.roleSessions, env, account, input.TargetID) != nil || c.mutationRemove(qMutationDeleteBindings, p.oldBindings, env, account, input.TargetID) != nil {
			return ErrRejected
		}
		return remove(mutationDeletePrincipalSQL, env, account, input.TargetID, int32(2))
	case "PutUserPolicy", "PutRolePolicy":
		if p.replacing {
			return update(mutationUpdatePolicySQL, env, account, input.TargetID, int32(p.kind), input.PolicyName, []byte(input.Document), int32(p.document.Size))
		}
		return insert(mutationPolicySQL, env, account, input.TargetID, int32(p.kind), input.PolicyName, int32(p.slot), []byte(input.Document), int32(p.document.Size))
	case "DeleteUserPolicy", "DeleteRolePolicy":
		return remove(mutationDeletePolicySQL, env, account, input.TargetID, int32(p.kind), input.PolicyName)
	case "UpdateAssumeRolePolicy":
		if c.mutationRemove(qMutationDeleteBindings, p.oldBindings, env, account, input.TargetID) != nil || update(mutationUpdateTrustSQL, env, account, input.TargetID, []byte(input.Document), int32(p.trust.Size)) != nil {
			return ErrRejected
		}
		return c.insertMutationBindings(input.TargetID, p.bindings)
	case "CreateAccessKey":
		if insert(mutationIAMKeySQL, env, account, proposal.PublicID, input.TargetID, int32(p.slot), proposal.Issued.Seconds, proposal.Issued.Nanoseconds) != nil {
			return ErrRejected
		}
		return insert(mutationCiphertextSQL, env, account, proposal.PublicID, int32(3), proposal.SecretRecordID[:], int32(1), h.state.Control.ActiveKey.ID[:], envelope)
	case "UpdateAccessKey":
		return update(mutationStatusSQL, env, account, input.CredentialID, input.TargetID, input.Status)
	case "DeleteAccessKey":
		if remove(mutationDeleteCiphertextSQL, env, account, input.CredentialID) != nil {
			return ErrRejected
		}
		return remove(mutationDeleteKeySQL, env, account, input.CredentialID, input.TargetID)
	case "AssumeRole":
		if c.mutationRemove(qMutationSweepSecrets, p.expired, env, account, p.sweepAt.Seconds, p.sweepAt.Nanoseconds) != nil || c.mutationRemove(qMutationSweepSessions, p.expired, env, account, p.sweepAt.Seconds, p.sweepAt.Nanoseconds) != nil {
			return ErrRejected
		}
		if insert(mutationSessionSQL, env, account, proposal.PublicID, input.TargetID, int32(p.slot), input.SessionName, proposal.TokenHash[:], proposal.Issued.Seconds, proposal.Issued.Nanoseconds, proposal.Expires.Seconds, proposal.Expires.Nanoseconds) != nil {
			return ErrRejected
		}
		return insert(mutationCiphertextSQL, env, account, proposal.PublicID, int32(4), proposal.SecretRecordID[:], int32(2), h.state.Control.ActiveKey.ID[:], envelope)
	}
	return ErrRejected
}
func (c *Control) insertMutationBindings(role string, bindings []plannedBinding) error {
	if len(bindings) < 1 || len(bindings) > 2048 {
		return ErrRejected
	}
	for _, b := range bindings {
		var user any
		if !b.root {
			user = b.id
		}
		if c.mutationExec(mutationBindingSQL, "INSERT 0 1", c.binding.Environment[:], c.binding.Account[:], role, int32(b.statement), int32(b.principal), int32(b.slot), b.arn, b.root, user) != nil {
			return ErrRejected
		}
	}
	return nil
}
