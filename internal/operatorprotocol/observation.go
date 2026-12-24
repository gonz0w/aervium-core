// SPDX-License-Identifier: BSD-3-Clause
package operatorprotocol

import (
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/timeformat"
)

const MaxResultBytes = 4096

type ResultState string

const (
	Installed   ResultState = "installed"
	Provisioned ResultState = "provisioned"
	Compatible  ResultState = "compatible"
	Stopped     ResultState = "stopped"
)

// EncodeResult projects supplied completion metadata. It does not confirm that
// any action/cleanup occurred and cannot be registered as a real operator alone.
// The native consumer must stage/clean up before delivering the returned bytes.
func EncodeResult(r *Request, state ResultState) ([]byte, error) {
	if r == nil || r.config == nil {
		return nil, ErrProtocol
	}
	if !(r.action == Install && state == Installed || r.action == Provision && state == Provisioned || r.action == Status && state == Compatible || r.action == Start && state == Stopped) {
		return nil, ErrProtocol
	}
	w := struct {
		Format      string      `json:"format"`
		Version     int         `json:"version"`
		Action      Action      `json:"action"`
		State       ResultState `json:"state"`
		ProfilePath string      `json:"profile_path,omitempty"`
	}{Format: "aervium-operator-result", Version: 1, Action: r.action, State: state}
	if r.action == Provision {
		v, e := r.config.Values()
		if e != nil {
			return nil, ErrProtocol
		}
		w.ProfilePath = v.Paths.ProfileDir + "/bootstrap-v1.json"
	}
	b, e := json.Marshal(w)
	if e != nil || len(b)+1 > MaxResultBytes {
		return nil, ErrProtocol
	}
	return append(b, '\n'), nil
}

type Failure string

const (
	InvalidInput     Failure = "invalid-input"
	NotAuthorized    Failure = "not-authorized"
	Busy             Failure = "busy"
	Incompatible     Failure = "incompatible"
	Unavailable      Failure = "unavailable"
	RecoveryRequired Failure = "recovery-required"
)

func EncodeFailure(f Failure) ([]byte, int, error) {
	switch f {
	case InvalidInput, NotAuthorized, Busy, Incompatible, Unavailable:
		return []byte(string(f) + "\n"), 2, nil
	case RecoveryRequired:
		return []byte(string(f) + "\n"), 3, nil
	default:
		return nil, 0, ErrProtocol
	}
}

// Presence is a bounded supplied observation, not original custody/commit proof.
type Presence uint8

const (
	Absent Presence = iota
	Complete
	Invalid
	Unknown
)

// Snapshot is detached model data. No provider, descriptor or authority can be
// constructed from it. Complete means the supplying observer's claim only.
type Snapshot struct {
	// These are byte/count observations only, never a live native binding.
	ExpectedEnvironmentID, EnvironmentID, ExpectedAccountID, AccountID string
	ExpectedKeyID, KeyID                                               string
	LifetimeCount, AttemptRows                                         uint32
	// AttemptCount belongs to the selected bound key lifetime, not a sum across keys.
	AttemptCount                           uint64
	WatermarkSeconds, WatermarkNanoseconds int64
	Installation, Bindings, Catalog        Presence
	Key, Registration, Account, Profile    Presence
	RetainedFailure, CleanupConfirmed      bool
}

func (Snapshot) String() string     { return "[bootstrap observation redacted]" }
func (s Snapshot) GoString() string { return s.String() }

type Classification string

const (
	InstalledEmpty       Classification = "installed-empty"
	KeyOnly              Classification = "key-only"
	RegisteredOnly       Classification = "registered-only"
	CommittedUndelivered Classification = "committed-undelivered"
	CompleteProfile      Classification = "complete-profile"
	NeedsRecovery        Classification = "recovery-required"
	NotCompatible        Classification = "not-compatible"
)

// ClassifyFirstProvision narrows Classify to one initial installer attempt,
// before any service activity. Registration establishes one lifetime. The
// bootstrap key, CA, leaf and cursor each require their own reservation.
func ClassifyFirstProvision(s Snapshot) (Classification, error) {
	state, err := Classify(s)
	if err != nil {
		return "", err
	}
	switch state {
	case RegisteredOnly, CommittedUndelivered, CompleteProfile:
		if s.LifetimeCount != 1 || s.AttemptCount > 4 || (state != RegisteredOnly && s.AttemptCount != 4) {
			return NeedsRecovery, nil
		}
	}
	return state, nil
}

// Classify cannot grant freshness, permission to resume, profile disclosure or
// runtime readiness. Its output type is distinct from an operator ResultState.
func Classify(s Snapshot) (Classification, error) {
	observations := [...]Presence{s.Installation, s.Bindings, s.Catalog, s.Key, s.Registration, s.Account, s.Profile}
	for _, v := range observations {
		if v > Unknown {
			return "", ErrProtocol
		}
	}
	if s.RetainedFailure || !s.CleanupConfirmed {
		return NeedsRecovery, nil
	}
	for _, v := range observations {
		if v == Unknown {
			return NeedsRecovery, nil
		}
	}
	if s.Installation != Complete || s.Bindings != Complete || s.Catalog != Complete {
		return NotCompatible, nil
	}
	if !nonzeroID(s.ExpectedEnvironmentID) || s.EnvironmentID != s.ExpectedEnvironmentID || !account(s.ExpectedAccountID) || s.AccountID != s.ExpectedAccountID {
		return NotCompatible, nil
	}
	if s.LifetimeCount > 4096 || s.AttemptRows > 4096 || s.AttemptCount > 1<<24 {
		return NeedsRecovery, nil
	}
	if _, err := timeformat.New(s.WatermarkSeconds, s.WatermarkNanoseconds); err != nil {
		return NeedsRecovery, nil
	}
	if s.Key == Complete {
		if !nonzeroID(s.ExpectedKeyID) || s.KeyID != s.ExpectedKeyID {
			return NeedsRecovery, nil
		}
	} else if s.ExpectedKeyID != "" || s.KeyID != "" {
		return NeedsRecovery, nil
	}
	if s.Registration == Complete {
		if s.LifetimeCount < 1 || s.AttemptRows != s.LifetimeCount {
			return NeedsRecovery, nil
		}
	} else if s.LifetimeCount != 0 || s.AttemptRows != 0 || s.AttemptCount != 0 || s.WatermarkSeconds != 0 || s.WatermarkNanoseconds != 0 {
		return NeedsRecovery, nil
	}

	for _, v := range observations[3:] {
		if v == Invalid {
			return NeedsRecovery, nil
		}
	}
	if s.Key == Absent && s.Registration == Absent && s.Account == Absent && s.Profile == Absent {
		return InstalledEmpty, nil
	}
	if s.Key != Complete {
		return NeedsRecovery, nil
	}
	if s.Registration == Absent && s.Account == Absent && s.Profile == Absent {
		return KeyOnly, nil
	}
	if s.Registration != Complete {
		return NeedsRecovery, nil
	}
	if s.Account == Absent && s.Profile == Absent {
		return RegisteredOnly, nil
	}
	if s.Account != Complete {
		return NeedsRecovery, nil
	}
	if s.Profile == Absent {
		return CommittedUndelivered, nil
	}
	if s.Profile == Complete {
		return CompleteProfile, nil
	}
	return NeedsRecovery, nil
}
