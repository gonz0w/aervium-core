// SPDX-License-Identifier: BSD-3-Clause

// Package timeformat represents detached UTC metadata under M2 time-state v1.
// A Timestamp confers no clock, database, session or decision-time authority.
package timeformat

import (
	"errors"
	"time"
)

const maxUnixSeconds int64 = 253402300799
const maxNanoseconds int64 = 999999999

var (
	ErrTimestamp = errors.New("invalid UTC timestamp")
	ErrDuration  = errors.New("invalid positive seconds")
)

// Timestamp is immutable UTC seconds/nanoseconds metadata. Its zero value is
// the valid Unix epoch, not evidence that a database row or clock was admitted.
// Missing state and constructor errors must be handled separately by callers.
type Timestamp struct {
	seconds     int64
	nanoseconds int32
}

// New validates an exact pair without normalizing invalid nanoseconds.
func New(seconds, nanoseconds int64) (Timestamp, error) {
	if seconds < 0 || seconds > maxUnixSeconds || nanoseconds < 0 || nanoseconds > maxNanoseconds {
		return Timestamp{}, ErrTimestamp
	}
	return Timestamp{seconds: seconds, nanoseconds: int32(nanoseconds)}, nil
}

// FromTime converts the supplied instant to detached UTC wall metadata.
// It neither observes a clock nor preserves process-local monotonic information.
func FromTime(value time.Time) (Timestamp, error) {
	value = value.UTC()
	if value.Year() < 1970 || value.Year() > 9999 {
		return Timestamp{}, ErrTimestamp
	}
	return New(value.Unix(), int64(value.Nanosecond()))
}

// Parts returns the exact scalar metadata; it is not a database receipt.
func (value Timestamp) Parts() (seconds int64, nanoseconds int32) {
	return value.seconds, value.nanoseconds
}

// UTC returns the exact UTC instant without a monotonic clock reading.
func (value Timestamp) UTC() time.Time {
	return time.Unix(value.seconds, int64(value.nanoseconds)).UTC()
}

// Compare returns -1, 0 or 1 using exact lexicographic wall-time order.
func (value Timestamp) Compare(other Timestamp) int {
	if value.seconds < other.seconds || value.seconds == other.seconds && value.nanoseconds < other.nanoseconds {
		return -1
	}
	if value.seconds > other.seconds || value.seconds == other.seconds && value.nanoseconds > other.nanoseconds {
		return 1
	}
	return 0
}

// AddPositiveSeconds checks positive whole-second arithmetic while preserving
// nanoseconds. Callers must separately enforce the admitted session/policy limits;
// the result is metadata, not an issued session or an admitted expiry decision.
func (value Timestamp) AddPositiveSeconds(seconds int64) (Timestamp, error) {
	if seconds <= 0 || seconds > maxUnixSeconds-value.seconds {
		return Timestamp{}, ErrDuration
	}
	return Timestamp{seconds: value.seconds + seconds, nanoseconds: value.nanoseconds}, nil
}
