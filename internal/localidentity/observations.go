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
	for j := range 18 {
		var b []byte
		switch {
		case j == 0:
			b = o.Passwd
		case j == 1:
			b = o.Group
		case j < 8:
			b = o.Accounts[j-2]
		default:
			b = o.Groups[j-8]
		}
		if p.checkObservation(j, b) != nil {
			return ErrIdentity
		}
	}
	return nil
}

// Check each confirmed stdout before launching a subsequent child. The full
// supplied-observation comparison and private executor share the same rules.
func (p *Plan) checkObservation(index int, b []byte) error {
	if !p.valid() || index < 0 || index >= 18 {
		return ErrIdentity
	}
	if index == 0 || index >= 2 && index < 8 {
		rows, ok := parseAccounts(b, true)
		if !ok {
			return ErrIdentity
		}
		if index == 0 {
			if len(rows) != len(p.inventory.users) {
				return ErrIdentity
			}
			for name, want := range p.inventory.users {
				if got, exists := rows[name]; !exists || got != want {
					return ErrIdentity
				}
			}
		} else {
			want := p.accounts[(index-2)/2]
			if got, exists := rows[want.name]; len(rows) != 1 || !exists || got != want {
				return ErrIdentity
			}
		}
	} else {
		rows, ok := parseGroups(b, true)
		if !ok {
			return ErrIdentity
		}
		if index == 1 {
			if len(rows) != len(p.inventory.groups) {
				return ErrIdentity
			}
			for name, want := range p.inventory.groups {
				if got, exists := rows[name]; !exists || !sameGroup(got, want) {
					return ErrIdentity
				}
			}
		} else {
			want := p.groups[(index-8)/2]
			if got, exists := rows[want.name]; len(rows) != 1 || !exists || !sameGroup(got, want) {
				return ErrIdentity
			}
		}
	}
	return nil
}

func sameGroup(a, b group) bool {
	return a.name == b.name && a.password == b.password && a.gid == b.gid && slices.Equal(a.members, b.members)
}
