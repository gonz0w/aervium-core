// SPDX-License-Identifier: BSD-3-Clause
// Package installerbinding derives and compares the fixed offline installer
// binding. Public metadata and private authentication-source acquisition provide
// no installer owner or permission to connect, provision, change authentication
// files or release an ownership lock.
package installerbinding

import (
	"errors"
	"slices"
	"strconv"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

var ErrBinding = errors.New("offline installer binding rejected")

const administrator = "postgres"
const peerMap = "aervium_installer_v1"

// Route is an explicit expected route and record pair, never an executable DSN
// or evidence that the records are installed/effective. Quoted HBA identifiers
// remain literal even when a configured database is named all or replication.
type Route struct {
	Network, Address, Database, User  string
	DataDirectory, HBAFile, IdentFile string
	HBARule, IdentRule                string
	Port                              uint16
}

type Kind uint8

const (
	Directory Kind = iota + 1
	Socket
	Regular
)

// Node and Process are detached observations of original native objects. The
// process start identity must be obtained independently of LOCAL_PEERCRED's
// cached listener PID; neither a PID alone nor SQL's own claims suffice.
type Node struct {
	Device, Inode uint64
	UID, GID      uint32
	Mode          uint16
	Kind          Kind
	Links         uint32
}
type Process struct {
	PID, UID, GID uint32
	Start         uint64
}
type Source struct {
	Node   Node
	SHA256 [32]byte
	Line   uint32
	Record string
}

// Provenance expectations come from independently admitted held installation
// sources, never the observed database or a receipt. Equality here cannot prove
// those origins, native ACL/FS/ancestor custody, liveness or retained ownership.
type Provenance struct {
	SocketDirectory, Socket, DataDirectory Node
	Postmaster                             Process
	SystemIdentifier                       uint64
	HBA, Ident                             Source
}

// Session contains fixed read-only SQL observations. Administrative privileges
// must already exist; matching them does not create a role or add a grant.
type Session struct {
	AuthenticatedIdentity, SessionUser, CurrentUser string
	Database, DatabaseOwner, DataDirectory          string
	SocketDirectory, HBAFile, IdentFile             string
	SystemIdentifier                                uint64
	Port                                            uint16
	Superuser, CanLogin                             bool
}
type Observation struct {
	Before, After        localidentity.Credentials
	Native               Provenance
	PeerUID, ListenerPID uint32
	SQL                  Session
}

type Plan struct {
	values durableconfig.Values
	valid  bool
}

// New uses the existing immutable config and PG-environment refusal policy.
// It opens nothing and accepts no role, map, password or fallback override.
func New(config *durableconfig.Config, environment []string) (*Plan, error) {
	v, err := config.Values()
	if err != nil || durableconfig.CheckEnvironment(environment) != nil {
		return nil, ErrBinding
	}
	// FreeBSD PATH_MAX includes the NUL. A valid PGDATA spelling need not
	// leave room for these fixed authentication filenames.
	if len(v.Database.DataDir)+len("/pg_ident.conf") > 1023 {
		return nil, ErrBinding
	}
	return &Plan{values: v, valid: true}, nil
}

func (p *Plan) Route() (Route, error) {
	if p == nil || !p.valid {
		return Route{}, ErrBinding
	}
	d := p.values.Database
	return Route{
		Network: "unix", Address: d.SocketDir + "/.s.PGSQL." + strconv.Itoa(int(d.Port)),
		Database: d.Name, User: administrator, DataDirectory: d.DataDir, Port: d.Port,
		HBAFile: d.DataDir + "/pg_hba.conf", IdentFile: d.DataDir + "/pg_ident.conf",
		HBARule:   "local \"" + d.Name + "\" \"postgres\" peer map=" + peerMap + "\n",
		IdentRule: peerMap + " root postgres\n",
	}, nil
}

// Compare checks complete detached observations against independent expected
// provenance. A nil result is a comparison only, not a reusable owner/lease or
// authorization to open SQL, mutate state, publish a profile or report cleanup.
// A future native owner must retain/revalidate sources and original process,
// socket, cluster and credential custody before every private use.
func (p *Plan) Compare(expected Provenance, observed Observation) error {
	r, err := p.Route()
	if err != nil || !p.provenance(expected) || !root(observed.Before, observed.After) ||
		observed.Native != expected || observed.PeerUID != p.values.Owners.PostgresUID ||
		observed.ListenerPID != expected.Postmaster.PID {
		return ErrBinding
	}
	s := observed.SQL
	if s.AuthenticatedIdentity != "peer:root" || s.SessionUser != administrator ||
		s.CurrentUser != administrator || !s.Superuser || !s.CanLogin ||
		s.Database != r.Database || s.DatabaseOwner != administrator ||
		s.DataDirectory != r.DataDirectory || s.SocketDirectory != p.values.Database.SocketDir ||
		s.Port != r.Port || s.HBAFile != r.HBAFile || s.IdentFile != r.IdentFile ||
		s.SystemIdentifier != expected.SystemIdentifier {
		return ErrBinding
	}
	return nil
}

func (p *Plan) provenance(v Provenance) bool {
	r, _ := p.Route()
	owner, group := p.values.Owners.PostgresUID, p.values.Owners.SocketGID
	if !node(v.SocketDirectory, Directory, owner, group, 0750) ||
		!node(v.Socket, Socket, owner, group, 0770) || v.Socket.Links != 1 ||
		!node(v.DataDirectory, Directory, owner, v.DataDirectory.GID, 0700) ||
		v.DataDirectory.GID == group ||
		v.Postmaster.PID == 0 || v.Postmaster.PID > 2147483647 || v.Postmaster.Start == 0 ||
		v.Postmaster.UID != owner || v.Postmaster.GID != v.DataDirectory.GID || v.SystemIdentifier == 0 {
		return false
	}
	for _, s := range []Source{v.HBA, v.Ident} {
		if !node(s.Node, Regular, owner, v.DataDirectory.GID, 0600) || s.Node.Links != 1 ||
			s.SHA256 == ([32]byte{}) || s.Line == 0 || s.Line > 4096 {
			return false
		}
	}
	nodes := [...]Node{v.SocketDirectory, v.Socket, v.DataDirectory, v.HBA.Node, v.Ident.Node}
	for i, a := range nodes {
		for _, b := range nodes[:i] {
			if a.Device == b.Device && a.Inode == b.Inode {
				return false
			}
		}
	}
	return v.HBA.Record == r.HBARule && v.Ident.Record == r.IdentRule
}

func node(n Node, kind Kind, uid, gid uint32, mode uint16) bool {
	return n.Inode != 0 && n.Kind == kind && n.UID == uid && n.GID == gid && gid > 0 &&
		gid <= 2147483647 && n.Mode == mode && n.Links > 0
}

func root(before, after localidentity.Credentials) bool {
	for _, c := range []localidentity.Credentials{before, after} {
		if c.Tainted || c.RealUID != 0 || c.EffectiveUID != 0 || c.SavedUID != 0 ||
			c.RealGID != 0 || c.EffectiveGID != 0 || c.SavedGID != 0 || len(c.Groups) == 0 || len(c.Groups) > localidentity.MaxLines || c.Groups[0] != 0 {
			return false
		}
		for i, gid := range c.Groups {
			if gid > 2147483647 || i > 0 && gid <= c.Groups[i-1] {
				return false
			}
		}
	}
	return slices.Equal(before.Groups, after.Groups)
}

func (Route) String() string           { return "[installer route redacted]" }
func (r Route) GoString() string       { return r.String() }
func (Node) String() string            { return "[installer node redacted]" }
func (n Node) GoString() string        { return n.String() }
func (Process) String() string         { return "[installer process redacted]" }
func (p Process) GoString() string     { return p.String() }
func (Source) String() string          { return "[installer auth source redacted]" }
func (s Source) GoString() string      { return s.String() }
func (Provenance) String() string      { return "[installer provenance redacted]" }
func (p Provenance) GoString() string  { return p.String() }
func (Session) String() string         { return "[installer SQL observation redacted]" }
func (s Session) GoString() string     { return s.String() }
func (Observation) String() string     { return "[installer observation redacted]" }
func (o Observation) GoString() string { return o.String() }
func (Plan) String() string            { return "[installer comparison plan redacted]" }
func (p Plan) GoString() string        { return p.String() }
