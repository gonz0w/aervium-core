// SPDX-License-Identifier: BSD-3-Clause
package timeformat_test

import (
	"math"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/timeformat"
)

func mustTimestamp(t *testing.T, seconds, nanoseconds int64) timeformat.Timestamp {
	t.Helper()
	value, err := timeformat.New(seconds, nanoseconds)
	if err != nil {
		t.Fatal("valid pair rejected")
	}
	return value
}

// Portable T01 subset: exact range, no normalization and fixed error categories.
func TestTimestampBounds(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		seconds, nanoseconds int64
	}{
		{"epoch", 0, 0}, {"epoch-fraction", 0, 1},
		{"fraction-max", 0, 999999999}, {"last-second", 253402300799, 0},
		{"last-instant", 253402300799, 999999999},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := mustTimestamp(t, tc.seconds, tc.nanoseconds)
			seconds, nanoseconds := value.Parts()
			if seconds != tc.seconds || int64(nanoseconds) != tc.nanoseconds {
				t.Fatal("pair changed during construction")
			}
		})
	}
	for _, tc := range []struct {
		name                 string
		seconds, nanoseconds int64
	}{
		{"negative-second", -1, 0}, {"seconds-over-range", 253402300800, 0},
		{"seconds-min-int", math.MinInt64, 0}, {"seconds-max-int", math.MaxInt64, 0},
		{"negative-fraction", 1, -1}, {"fraction-next-second", 1, 1000000000},
		{"fraction-min-int", 1, math.MinInt64}, {"fraction-max-int", 1, math.MaxInt64},
		{"normalizable-past-epoch", -1, 1000000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := timeformat.New(tc.seconds, tc.nanoseconds)
			if err != timeformat.ErrTimestamp || value != (timeformat.Timestamp{}) || err.Error() != "invalid UTC timestamp" {
				t.Fatal("invalid pair normalized or changed error category")
			}
		})
	}
	if zero := (timeformat.Timestamp{}); zero != mustTimestamp(t, 0, 0) || zero.UTC() != time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatal("zero value is not the valid epoch")
	}
}

// Portable T01 subset: calendar oracles are independent of the pair constructor.
func TestUTCCalendarConversion(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		seconds, nanoseconds int64
		calendar             time.Time
	}{
		{"epoch", 0, 0, time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"year-2000-fraction", 946684800, 123456789, time.Date(2000, 1, 1, 0, 0, 0, 123456789, time.UTC)},
		{"year-2038", 2147483648, 1, time.Date(2038, 1, 19, 3, 14, 8, 1, time.UTC)},
		{"beyond-unixnano", 32503680000, 987654321, time.Date(3000, 1, 1, 0, 0, 0, 987654321, time.UTC)},
		{"last-instant", 253402300799, 999999999, time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := mustTimestamp(t, tc.seconds, tc.nanoseconds)
			if value.UTC() != tc.calendar || value.UTC().Location() != time.UTC {
				t.Fatal("UTC conversion differs from calendar oracle")
			}
			for _, input := range []time.Time{tc.calendar, tc.calendar.In(time.FixedZone("synthetic-offset", -5*3600))} {
				got, err := timeformat.FromTime(input)
				if err != nil || got != value {
					t.Fatal("supplied instant changed during UTC conversion")
				}
			}
		})
	}
	for _, input := range []time.Time{
		{}, time.Date(1969, 12, 31, 23, 59, 59, 999999999, time.UTC),
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		got, err := timeformat.FromTime(input)
		if err != timeformat.ErrTimestamp || got != (timeformat.Timestamp{}) {
			t.Fatal("out-of-range calendar instant accepted")
		}
	}
}

// Portable T01 subset: all pairs compared against independent Go UTC ordering.
func TestLexicographicOrder(t *testing.T) {
	pairs := [][2]int64{{0, 0}, {0, 1}, {0, 999999999}, {1, 0}, {1, 1},
		{2147483647, 999999999}, {2147483648, 0}, {32503680000, 123456789},
		{253402300799, 0}, {253402300799, 999999999}}
	for _, left := range pairs {
		for _, right := range pairs {
			a, b := mustTimestamp(t, left[0], left[1]), mustTimestamp(t, right[0], right[1])
			want := 0
			if time.Unix(left[0], left[1]).UTC().Before(time.Unix(right[0], right[1]).UTC()) {
				want = -1
			} else if time.Unix(left[0], left[1]).UTC().After(time.Unix(right[0], right[1]).UTC()) {
				want = 1
			}
			if a.Compare(b) != want || b.Compare(a) != -want {
				t.Fatal("lexicographic order differs from independent wall-time comparison")
			}
		}
	}
}

// Portable T02 subset: arithmetic only, not policy limits or session admission.
func TestPositiveSeconds(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		start, nanoseconds, add, seconds int64
	}{
		{"epoch-one", 0, 0, 1, 1},
		{"fraction-preserved", 946684800, 123456789, 3600, 946688400},
		{"beyond-unixnano", 32503680000, 987654321, 900, 32503680900},
		{"final-capacity", 253402300798, 999999999, 1, 253402300799},
		{"large-seconds-not-duration", 0, 1, 253402300799, 253402300799},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := mustTimestamp(t, tc.start, tc.nanoseconds)
			got, err := original.AddPositiveSeconds(tc.add)
			seconds, nanoseconds := got.Parts()
			if err != nil || seconds != tc.seconds || int64(nanoseconds) != tc.nanoseconds || got.Compare(original) != 1 {
				t.Fatal("valid addition changed fraction or order")
			}
			if tc.add <= 3600 && got.UTC() != original.UTC().Add(time.Duration(tc.add)*time.Second) {
				t.Fatal("bounded addition differs from independent time oracle")
			}
		})
	}
	for _, tc := range []struct{ start, add int64 }{
		{0, 0}, {0, -1}, {0, math.MinInt64}, {0, math.MaxInt64},
		{253402300799, 1}, {253402300798, 2},
	} {
		original := mustTimestamp(t, tc.start, 987654321)
		got, err := original.AddPositiveSeconds(tc.add)
		if err != timeformat.ErrDuration || got != (timeformat.Timestamp{}) || err.Error() != "invalid positive seconds" {
			t.Fatal("invalid duration wrapped, extended range or changed error category")
		}
	}
}

func TestImmutableCopies(t *testing.T) {
	original := mustTimestamp(t, 946684800, 123456789)
	copy := original
	later, err := copy.AddPositiveSeconds(900)
	if err != nil || original != copy || original.Compare(later) != -1 {
		t.Fatal("copied arithmetic changed the original")
	}
	seconds, nanoseconds := copy.Parts()
	seconds++
	nanoseconds++
	changed := mustTimestamp(t, seconds, int64(nanoseconds))
	if changed == copy || original != mustTimestamp(t, 946684800, 123456789) || copy != original {
		t.Fatal("detached fields changed retained metadata")
	}
}

// A supplied monotonic-bearing value is conversion input, never clock authority.
func TestMonotonicMetadataDiscarded(t *testing.T) {
	input := time.Now()
	if input == input.Round(0) {
		t.Fatal("supplied fixture has no monotonic reading")
	}
	got, err := timeformat.FromTime(input)
	if err != nil || got.UTC() != input.UTC() || got.UTC() != got.UTC().Round(0) {
		t.Fatal("conversion retained monotonic data or changed wall instant")
	}
}
