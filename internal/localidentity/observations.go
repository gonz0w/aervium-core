// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import "slices"

// Observations contains supplied successful getent stdout only. It does not
// establish successful exit, empty stderr, caller credentials or helper custody.
// Account pairs are UID/name for writer, migrator, postgres. Group pairs are
// GID/name for their private groups, operator, socket, in that fixed order.
type Observations struct {
	Passwd, Group []byte
	Accounts      [6][]byte
	Groups        [10][]byte
}

func (Observations) String() string     { return "[local libc observations redacted]" }
func (o Observations) GoString() string { return o.String() }

// CheckObservations compares complete inventories and all sixteen keyed rows.
// No helper, files, environment or process is read or invoked here.
func (p *Plan) CheckObservations(o Observations) error {
	if !p.valid() {
		return ErrIdentity
	}
	u, ok := parseAccounts(o.Passwd, true)
	if !ok || len(u) != len(p.inventory.users) {
		return ErrIdentity
	}
	for name, want := range p.inventory.users {
		if got, exists := u[name]; !exists || got != want {
			return ErrIdentity
		}
	}
	g, ok := parseGroups(o.Group, true)
	if !ok || len(g) != len(p.inventory.groups) {
		return ErrIdentity
	}
	for name, want := range p.inventory.groups {
		if got, exists := g[name]; !exists || !sameGroup(got, want) {
			return ErrIdentity
		}
	}
	for j, b := range o.Accounts {
		rows, ok := parseAccounts(b, true)
		want := p.accounts[j/2]
		if !ok || len(rows) != 1 {
			return ErrIdentity
		}
		if got, exists := rows[want.name]; !exists || got != want {
			return ErrIdentity
		}
	}
	for j, b := range o.Groups {
		rows, ok := parseGroups(b, true)
		want := p.groups[j/2]
		if !ok || len(rows) != 1 {
			return ErrIdentity
		}
		if got, exists := rows[want.name]; !exists || !sameGroup(got, want) {
			return ErrIdentity
		}
	}
	return nil
}

func sameGroup(a, b group) bool {
	return a.name == b.name && a.password == b.password && a.gid == b.gid && slices.Equal(a.members, b.members)
}
