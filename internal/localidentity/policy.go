// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import "github.com/gonz0w/aervium-core/internal/durableconfig"

// Account and Expectations are detached metadata, never OS/DB authority.
type Account struct {
	Name            string
	UID, PrimaryGID uint32
}

type Expectations struct {
	Writer, Migrator, Postgres Account
	OperatorGID, SocketGID     uint32
}

func (Account) String() string          { return "[local account expectation redacted]" }
func (a Account) GoString() string      { return a.String() }
func (Expectations) String() string     { return "[local identity expectations redacted]" }
func (e Expectations) GoString() string { return e.String() }

// Plan retains the immutable inventory and config-selected comparisons. It has
// no native validity/lifetime handle and cannot authorize an action by itself.
type Plan struct {
	inventory *Inventory
	expected  Expectations
	accounts  [3]account
	groups    [5]group
}

func (Plan) String() string     { return "[local identity comparison plan redacted]" }
func (p Plan) GoString() string { return p.String() }

func (p *Plan) valid() bool { return p != nil && p.inventory != nil && p.inventory.valid }

func (p *Plan) Expectations() (Expectations, error) {
	if !p.valid() {
		return Expectations{}, ErrIdentity
	}
	return p.expected, nil
}

// Plan selects only UIDs/GIDs from a parsed configuration, counts protected
// aliases, and checks the union of every primary and explicit group member.
func (i *Inventory) Plan(c *durableconfig.Config) (*Plan, error) {
	if i == nil || !i.valid {
		return nil, ErrIdentity
	}
	v, err := c.Values()
	if err != nil {
		return nil, ErrIdentity
	}
	return i.planIDs([3]uint32{v.Owners.WriterUID, v.Owners.MigratorUID, v.Owners.PostgresUID}, v.Owners.OperatorGID, v.Owners.SocketGID)
}

// CatalogPlan compares the admitted disposable seed's fixed peer expectations
// against a complete PUBLIC inventory. It opens no files, invokes no libc/getent
// lookup, and supplies no kernel/source/operation authority. Product Plan still
// requires a parsed durable configuration; this separate qualification profile
// cannot change that boundary or weaken ordinary selected-peer alias rules.
func (i *Inventory) CatalogPlan(want Expectations) (*Plan, error) {
	if i == nil || !i.valid || want.Writer.Name != "aervium" || want.Migrator.Name != "aervium_migrate" || want.Postgres.Name != "postgres" {
		return nil, ErrIdentity
	}
	root, ok := i.users["root"]
	if !ok || root.uid != 0 || root.gid != 0 {
		return nil, ErrIdentity
	}
	// Root's complete public effective groups must be exactly group zero.
	// Historical root aliases (e.g. FreeBSD toor) do not become ordinary peers
	// or provide controller source/parent authority via a matching UID.
	for gid, members := range i.members {
		if gid != 0 && members["root"] {
			return nil, ErrIdentity
		}
	}
	uids := [3]uint32{want.Writer.UID, want.Migrator.UID, want.Postgres.UID}
	for _, id := range uids {
		if id == 0 || id > maxID {
			return nil, ErrIdentity
		}
	}
	if uids[0] == uids[1] || uids[0] == uids[2] || uids[1] == uids[2] {
		return nil, ErrIdentity
	}
	for _, id := range []uint32{want.Writer.PrimaryGID, want.Migrator.PrimaryGID, want.Postgres.PrimaryGID, want.OperatorGID, want.SocketGID} {
		if id == 0 || id > maxID {
			return nil, ErrIdentity
		}
	}
	p, e := i.planIDs(uids, want.OperatorGID, want.SocketGID)
	if e != nil || p.expected != want {
		return nil, ErrIdentity
	}
	return p, nil
}

func (i *Inventory) planIDs(uids [3]uint32, operator, socket uint32) (*Plan, error) {
	// Keep a private value copy: callers can assign a different parsed Inventory
	// to *i even though its fields/maps are private. The maps have no mutating
	// API, so sharing those immutable maps preserves this snapshot safely.
	snapshot := *i
	p := &Plan{inventory: &snapshot}
	for j, uid := range uids {
		count := 0
		for _, row := range i.users {
			if row.uid == uid {
				p.accounts[j] = row
				count++
			}
		}
		if count != 1 {
			return nil, ErrIdentity
		}
	}
	gids := [5]uint32{p.accounts[0].gid, p.accounts[1].gid, p.accounts[2].gid, operator, socket}
	seenGIDs := make(map[uint32]bool, len(gids))
	for j, gid := range gids {
		if gid == 0 || seenGIDs[gid] {
			return nil, ErrIdentity
		}
		seenGIDs[gid] = true
		count := 0
		for _, row := range i.groups {
			if row.gid == gid {
				p.groups[j] = row
				count++
			}
		}
		if count != 1 {
			return nil, ErrIdentity
		}
		want := make(map[string]bool)
		if j < 3 {
			want[p.accounts[j].name] = true
		} else {
			want[p.accounts[0].name] = true
			want[p.accounts[1].name] = true
			if j == 4 {
				want[p.accounts[2].name] = true
			}
		}
		if !sameMembers(i.members[gid], want) {
			return nil, ErrIdentity
		}
	}
	for j, a := range p.accounts {
		want := map[uint32]bool{a.gid: true, socket: true}
		if j < 2 {
			want[operator] = true
		}
		for _, g := range i.groups {
			if i.members[g.gid][a.name] && !want[g.gid] {
				return nil, ErrIdentity
			}
		}
	}
	convert := func(a account) Account { return Account{a.name, a.uid, a.gid} }
	p.expected = Expectations{convert(p.accounts[0]), convert(p.accounts[1]), convert(p.accounts[2]), operator, socket}
	return p, nil
}

func sameMembers(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for name := range a {
		if !b[name] {
			return false
		}
	}
	return true
}

// Credentials is detached kernel observation metadata. Portable comparisons
// do not validate provenance; CaptureCredentials supplies an isolated native
// snapshot, never retained installation or operation authority.
type Credentials struct {
	RealUID, EffectiveUID, SavedUID uint32
	RealGID, EffectiveGID, SavedGID uint32
	Groups                          []uint32
	Tainted                         bool
}

func (Credentials) String() string     { return "[local credentials observation redacted]" }
func (c Credentials) GoString() string { return c.String() }

func (p *Plan) CheckWriter(before, after Credentials) error {
	return p.checkCredentials(0, before, after)
}
func (p *Plan) CheckMigrator(before, after Credentials) error {
	return p.checkCredentials(1, before, after)
}

func (p *Plan) checkCredentials(role int, before, after Credentials) error {
	if !p.valid() {
		return ErrIdentity
	}
	a := p.accounts[role]
	for _, c := range []Credentials{before, after} {
		if c.Tainted || c.RealUID != a.uid || c.EffectiveUID != a.uid || c.SavedUID != a.uid ||
			c.RealGID != a.gid || c.EffectiveGID != a.gid || c.SavedGID != a.gid || len(c.Groups) > MaxLines {
			return ErrIdentity
		}
		seen := map[uint32]bool{a.gid: true}
		for _, gid := range c.Groups {
			if gid == 0 || gid > maxID {
				return ErrIdentity
			}
			seen[gid] = true
		}
		if len(seen) != 3 || !seen[p.expected.OperatorGID] || !seen[p.expected.SocketGID] {
			return ErrIdentity
		}
	}
	return nil
}
