// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"bytes"
	"reflect"
	"sync"
	"testing"
)

func observationQueryFixture() [18][]string {
	return [18][]string{
		{"passwd"}, {"group"},
		{"passwd", "101"}, {"passwd", "writer_test"},
		{"passwd", "102"}, {"passwd", "migrator_test"},
		{"passwd", "103"}, {"passwd", "postgres_test"},
		{"group", "201"}, {"group", "writer_group"},
		{"group", "202"}, {"group", "migrator_group"},
		{"group", "203"}, {"group", "postgres_group"},
		{"group", "301"}, {"group", "operators"},
		{"group", "302"}, {"group", "sockets"},
	}
}

func TestObservationQueriesDetached(t *testing.T) {
	p := fixturePlan(t)
	queries, err := p.ObservationQueries()
	if err != nil || !reflect.DeepEqual(queries, observationQueryFixture()) {
		t.Fatal("fixed observation query sequence changed")
	}
	for slot := range queries {
		one, err := p.ObservationQueries()
		if err != nil {
			t.Fatal("detachment positive control failed")
		}
		for index := range one[slot] {
			one[slot][index] = "single-query mutation"
		}
		want := observationQueryFixture()
		for other := range one {
			if other != slot && !reflect.DeepEqual(one[other], want[other]) {
				t.Fatal("query slices alias each other")
			}
		}
	}
	for slot := range queries {
		for index := range queries[slot] {
			queries[slot][index] = "untrusted caller mutation\x00\n"
		}
		queries[slot] = append(queries[slot], "extra argument")
	}
	queries[0] = nil
	again, err := p.ObservationQueries()
	if err != nil || !reflect.DeepEqual(again, observationQueryFixture()) || p.CheckObservations(fixtureObservations()) != nil {
		t.Fatal("caller mutation changed plan or future queries")
	}
}

func TestSingleObservationBindings(t *testing.T) {
	p := fixturePlan(t)
	o := fixtureObservations()
	for slot := range 18 {
		for other := range 18 {
			input := observation(o, other)
			original := bytes.Clone(input)
			err := p.CheckObservation(slot, input)
			// UID/name queries intentionally return the same complete row.
			// Every other account/group/enumeration substitution must reject.
			want := bytes.Equal(input, observation(o, slot))
			if want != (err == nil) || err != nil && err != ErrIdentity {
				t.Fatal("single observation escaped its expected row binding")
			}
			if !bytes.Equal(input, original) {
				t.Fatal("single observation comparison mutated caller input")
			}
		}
		for _, input := range [][]byte{nil, {}, []byte("synthetic malformed canary\n")} {
			if err := p.CheckObservation(slot, input); err != ErrIdentity || err.Error() != "local identity comparison rejected" {
				t.Fatal("invalid single observation leaked error or admitted")
			}
		}
	}
}

func TestObservationPlanInvalidInputs(t *testing.T) {
	for _, p := range []*Plan{nil, {}} {
		queries, err := p.ObservationQueries()
		if err != ErrIdentity || err.Error() != "local identity comparison rejected" {
			t.Fatal("invalid query plan admitted or leaked error")
		}
		for _, args := range queries {
			if args != nil {
				t.Fatal("invalid query plan returned partial arguments")
			}
		}
		for slot := range 18 {
			if p.CheckObservation(slot, observation(fixtureObservations(), slot)) != ErrIdentity {
				t.Fatal("invalid plan admitted a supplied observation")
			}
		}
	}
	p := fixturePlan(t)
	for _, slot := range []int{-4096, -1, 18, 19, 4096} {
		if p.CheckObservation(slot, observation(fixtureObservations(), 2)) != ErrIdentity {
			t.Fatal("out-of-range observation slot admitted")
		}
	}
}

func TestObservationPlanConcurrentCopies(t *testing.T) {
	p := fixturePlan(t)
	o := fixtureObservations()
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 25 {
				queries, err := p.ObservationQueries()
				if err != nil || !reflect.DeepEqual(queries, observationQueryFixture()) {
					t.Error("concurrent query results changed")
					return
				}
				for slot := range queries {
					queries[slot][0] = "caller-owned change"
					if p.CheckObservation(slot, observation(o, slot)) != nil {
						t.Error("concurrent detached mutation changed comparison")
						return
					}
				}
			}
		}()
	}
	workers.Wait()
	if p.CheckObservations(o) != nil {
		t.Fatal("concurrent callers changed retained plan")
	}
}
