// SPDX-License-Identifier: BSD-3-Clause
// Package databaseworker implements the fixed private database-child source
// boundary. Requests are detached metadata, never parent custody or permission
// to provision, release a lock, start a listener or accept a native baseline.
package databaseworker

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

var (
	errDatabaseAdmission = errors.New("database worker admission rejected")
	errDatabaseBusy      = errors.New("database ownership busy")
	errDatabaseCleanup   = errors.New("database worker cleanup unconfirmed")
)

// Fixed public classifications contain no driver, SQL, path or credential data.
var (
	ErrAdmission = errDatabaseAdmission
	ErrBusy      = errDatabaseBusy
	ErrCleanup   = errDatabaseCleanup
)

type databasePlan struct {
	values        durableconfig.Values
	initial       localidentity.Credentials
	peer          string
	administrator bool
	installer     InstallerBinding
	service       bool
	install       bool
}

// InstallerBinding is detached comparison metadata from the parent's original
// native collector. It grants no custody, process control or database authority.
type InstallerBinding struct {
	SystemIdentifier uint64 `json:"system_identifier"`
	ListenerPID      uint32 `json:"listener_pid"`
}

func (b InstallerBinding) valid() bool {
	return b.SystemIdentifier != 0 && b.ListenerPID > 0 && b.ListenerPID <= 2147483647
}
func (InstallerBinding) String() string     { return "[installer native comparison redacted]" }
func (b InstallerBinding) GoString() string { return b.String() }

type databaseConnection interface {
	open(context.Context) error
	tryLock(context.Context) (bool, error)
	check(context.Context) error
	close(context.Context) error
}

func (databasePlan) String() string     { return "[database child plan redacted]" }
func (p databasePlan) GoString() string { return p.String() }

func sameCredentials(a, b localidentity.Credentials) bool {
	return !a.Tainted && !b.Tainted && a.RealUID == b.RealUID && a.EffectiveUID == b.EffectiveUID && a.SavedUID == b.SavedUID && a.RealGID == b.RealGID && a.EffectiveGID == b.EffectiveGID && a.SavedGID == b.SavedGID && slices.Equal(a.Groups, b.Groups)
}

func credentialShape(c localidentity.Credentials) bool {
	if c.Tainted || c.RealUID != c.EffectiveUID || c.RealUID != c.SavedUID || c.RealGID != c.EffectiveGID || c.RealGID != c.SavedGID || len(c.Groups) < 1 || len(c.Groups) > localidentity.MaxLines || !slices.IsSorted(c.Groups) {
		return false
	}
	for i, id := range c.Groups {
		if id > 2147483647 || (i > 0 && id == c.Groups[i-1]) {
			return false
		}
	}
	return c.RealUID <= 2147483647 && c.RealGID <= 2147483647 && slices.Contains(c.Groups, c.RealGID)
}

func stepContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, errDatabaseAdmission
	}
	d, ok := ctx.Deadline()
	if !ok || !d.After(time.Now()) {
		return nil, nil, errDatabaseAdmission
	}
	work, cancel := context.WithDeadline(ctx, minTime(d, time.Now().Add(5*time.Second)))
	return work, cancel, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
