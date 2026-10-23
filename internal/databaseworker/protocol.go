// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

const MaxRequestBytes = 65536
const DeadlineEnvironment = "AERVIUM_DB_WORKER_DEADLINE_NS"
const ProtocolVersion = 8

type request struct {
	Version     uint8                     `json:"version"`
	Config      []byte                    `json:"config"`
	Credentials localidentity.Credentials `json:"credentials"`
	Peer        string                    `json:"peer"`
	Deadline    int64                     `json:"deadline_ns"`
	Installer   *InstallerBinding         `json:"installer,omitempty"`
	Service     bool                      `json:"service,omitempty"`
	Install     bool                      `json:"install,omitempty"`
}

// WriterRequest only encodes metadata from the parent's separately retained
// config/identity owner. Its bytes are not an admission token or native proof.
func WriterRequest(config *durableconfig.Config, identity *localidentity.Plan, initial localidentity.Credentials, deadline time.Time) ([]byte, error) {
	return writerRequest(config, identity, initial, deadline, false)
}

// ServiceRequest selects only the fixed writer lifecycle. The parent still
// retains and independently admits its original sources; these are metadata.
func ServiceRequest(config *durableconfig.Config, identity *localidentity.Plan, initial localidentity.Credentials, deadline time.Time) ([]byte, error) {
	return writerRequest(config, identity, initial, deadline, true)
}

func writerRequest(config *durableconfig.Config, identity *localidentity.Plan, initial localidentity.Credentials, deadline time.Time, service bool) ([]byte, error) {
	v, err := config.Values()
	if err != nil || identity.CheckWriter(initial, initial) != nil {
		return nil, ErrAdmission
	}
	e, err := identity.Expectations()
	if err != nil || e.Writer.UID != v.Owners.WriterUID {
		return nil, ErrAdmission
	}
	return encodeLifecycleRequest(config, initial, e.Writer.Name, nil, deadline, service)
}

// InstallerRequest is a fixed root/postgres route, never an administrator/DSN
// selector. The original installer must independently retain its full native
// socket/process/cluster/auth/lock provenance before supplying this metadata.
func InstallerRequest(config *durableconfig.Config, initial localidentity.Credentials, binding InstallerBinding, deadline time.Time) ([]byte, error) {
	if initial.RealUID != 0 || initial.RealGID != 0 || !binding.valid() {
		return nil, ErrAdmission
	}
	return encodeBoundRequest(config, initial, "root", &binding, deadline)
}

// InstallRequest selects only explicit schema installation on the fixed original
// root/postgres route. It cannot be combined with writer/service/provision work.
func InstallRequest(config *durableconfig.Config, initial localidentity.Credentials, binding InstallerBinding, deadline time.Time) ([]byte, error) {
	if initial.RealUID != 0 || initial.RealGID != 0 || !binding.valid() {
		return nil, ErrAdmission
	}
	return encodeLifecycleMode(config, initial, "root", &binding, deadline, false, true)
}

func encodeRequest(config *durableconfig.Config, c localidentity.Credentials, peer string, deadline time.Time) ([]byte, error) {
	return encodeBoundRequest(config, c, peer, nil, deadline)
}

func encodeBoundRequest(config *durableconfig.Config, c localidentity.Credentials, peer string, binding *InstallerBinding, deadline time.Time) ([]byte, error) {
	return encodeLifecycleRequest(config, c, peer, binding, deadline, false)
}

func encodeLifecycleRequest(config *durableconfig.Config, c localidentity.Credentials, peer string, binding *InstallerBinding, deadline time.Time, service bool) ([]byte, error) {
	return encodeLifecycleMode(config, c, peer, binding, deadline, service, false)
}
func encodeLifecycleMode(config *durableconfig.Config, c localidentity.Credentials, peer string, binding *InstallerBinding, deadline time.Time, service, install bool) ([]byte, error) {
	v, err := config.Values()
	if err != nil || !credentialShape(c) || !peerName(peer) || !validDeadline(deadline) {
		return nil, ErrAdmission
	}
	if install && (service || binding == nil || c.RealUID != 0) {
		return nil, ErrAdmission
	}
	if (c.RealUID == 0 && (service || c.RealGID != 0 || peer != "root" || binding == nil || !binding.valid())) || (c.RealUID != 0 && (c.RealUID != v.Owners.WriterUID || binding != nil)) {
		return nil, ErrAdmission
	}
	configBytes, err := encodeConfig(v)
	if err != nil {
		return nil, ErrAdmission
	}
	r := request{Version: ProtocolVersion, Config: configBytes, Credentials: c, Peer: peer, Deadline: deadline.UnixNano(), Service: service, Install: install}
	if binding != nil {
		owned := *binding
		r.Installer = &owned
	}
	r.Credentials.Groups = slices.Clone(c.Groups)
	b, err := json.Marshal(r)
	size := len(b)
	if err != nil || size < 1 || size > MaxRequestBytes {
		return nil, ErrAdmission
	}
	framed := make([]byte, 4+size)
	binary.BigEndian.PutUint32(framed[:4], uint32(size))
	copy(framed[4:], b)
	return framed, nil
}

func encodeConfig(v durableconfig.Values) ([]byte, error) {
	// Re-encode only the admitted existing public grammar; no new config field,
	// path, role, SQL, credential or secret selector is introduced.
	b, e := json.Marshal(map[string]any{
		"format": "aervium-durable-config", "version": 1, "account_id": v.AccountID,
		"owners":   map[string]any{"writer_uid": v.Owners.WriterUID, "migrator_uid": v.Owners.MigratorUID, "postgres_uid": v.Owners.PostgresUID, "operator_gid": v.Owners.OperatorGID, "socket_gid": v.Owners.SocketGID},
		"database": map[string]any{"name": v.Database.Name, "socket_dir": v.Database.SocketDir, "data_dir": v.Database.DataDir, "port": v.Database.Port},
		"paths":    map[string]any{"control_dir": v.Paths.ControlDir, "state_dir": v.Paths.StateDir, "key_file": v.Paths.KeyFile, "backup_dir": v.Paths.BackupDir, "export_dir": v.Paths.ExportDir, "profile_dir": v.Paths.ProfileDir},
		"listen":   map[string]any{"iam_port": v.Listen.IAMPort, "sts_port": v.Listen.STSPort},
	})
	if e != nil {
		return nil, ErrAdmission
	}
	if _, e = durableconfig.Parse(b); e != nil {
		return nil, ErrAdmission
	}
	return b, nil
}

func readRequest(input io.Reader, deadline time.Time) (databasePlan, error) {
	if input == nil || !validDeadline(deadline) {
		return databasePlan{}, ErrAdmission
	}
	var size [4]byte
	if _, e := io.ReadFull(input, size[:]); e != nil {
		return databasePlan{}, ErrAdmission
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 1 || n > MaxRequestBytes {
		return databasePlan{}, ErrAdmission
	}
	b := make([]byte, int(n))
	if _, e := io.ReadFull(input, b); e != nil {
		return databasePlan{}, ErrAdmission
	}
	var r request
	if json.Unmarshal(b, &r) != nil {
		return databasePlan{}, ErrAdmission
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(b, canonical) || r.Version != ProtocolVersion || r.Deadline != deadline.UnixNano() || !credentialShape(r.Credentials) || !peerName(r.Peer) {
		return databasePlan{}, ErrAdmission
	}
	c, e := durableconfig.Parse(r.Config)
	if e != nil {
		return databasePlan{}, ErrAdmission
	}
	v, e := c.Values()
	if e != nil {
		return databasePlan{}, ErrAdmission
	}
	canonicalConfig, e := encodeConfig(v)
	if e != nil || !bytes.Equal(r.Config, canonicalConfig) {
		return databasePlan{}, ErrAdmission
	}
	admin := r.Credentials.RealUID == 0
	if r.Install && (!admin || r.Service) {
		return databasePlan{}, ErrAdmission
	}
	if (admin && (r.Service || r.Credentials.RealGID != 0 || r.Peer != "root" || r.Installer == nil || !r.Installer.valid())) || (!admin && (r.Credentials.RealUID != v.Owners.WriterUID || r.Installer != nil)) {
		return databasePlan{}, ErrAdmission
	}
	r.Credentials.Groups = slices.Clone(r.Credentials.Groups)
	plan := databasePlan{values: v, initial: r.Credentials, peer: r.Peer, administrator: admin, service: r.Service, install: r.Install}
	if r.Installer != nil {
		plan.installer = *r.Installer
	}
	return plan, nil
}

func validDeadline(d time.Time) bool {
	left := time.Until(d)
	return d.UnixNano() > 0 && left > 0 && left <= 60*time.Second
}
func peerName(s string) bool {
	letter := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	if len(s) < 1 || len(s) > 32 || !(letter(s[0]) || s[0] == '_') {
		return false
	}
	for i := range s {
		c := s[i]
		if !(letter(c) || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

type Response byte

const (
	Ready Response = iota + 1
	Checked
	Closed
	Busy
	Rejected
	CleanupUnconfirmed
)

func WriteResponse(w io.Writer, code Response) error {
	if w == nil || code < Ready || code > CleanupUnconfirmed {
		return ErrAdmission
	}
	b := [8]byte{'A', 'E', 'D', 'B', ProtocolVersion, byte(code), 0, 0}
	n, e := w.Write(b[:])
	if e != nil || n != len(b) {
		return ErrAdmission
	}
	return nil
}
func ReadResponse(r io.Reader) (Response, error) {
	var b [8]byte
	if r == nil {
		return 0, ErrAdmission
	}
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return 0, ErrAdmission
	}
	c := Response(b[5])
	if !bytes.Equal(b[:5], []byte{'A', 'E', 'D', 'B', ProtocolVersion}) || b[6] != 0 || b[7] != 0 || c < Ready || c > CleanupUnconfirmed {
		return 0, ErrAdmission
	}
	return c, nil
}
