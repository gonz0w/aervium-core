// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func fixtureObservations() Observations {
	u := strings.Split(strings.TrimSuffix(fixturePasswd, "\n"), "\n")
	g := strings.Split(strings.TrimSuffix(fixtureGroups, "\n"), "\n")
	for j := range g {
		g[j] = strings.TrimSuffix(g[j], ":")
	}
	o := Observations{Passwd: []byte(fixturePasswd), Group: []byte(strings.Join(g, "\n") + "\n")}
	for j := range o.Accounts {
		o.Accounts[j] = []byte(u[2+j/2] + "\n")
	}
	for j := range o.Groups {
		o.Groups[j] = []byte(g[1+j/2] + "\n")
	}
	return o
}

// slot addresses the fixed observation sequence: enumerations, six account
// observations, ten group observations. It executes no lookup.
func replaceObservation(o *Observations, index int, b []byte) {
	switch {
	case index == 0:
		o.Passwd = b
	case index == 1:
		o.Group = b
	case index < 8:
		o.Accounts[index-2] = b
	default:
		o.Groups[index-8] = b
	}
}

func observation(o Observations, index int) []byte {
	switch {
	case index == 0:
		return o.Passwd
	case index == 1:
		return o.Group
	case index < 8:
		return o.Accounts[index-2]
	default:
		return o.Groups[index-8]
	}
}

func TestObservationPositive(t *testing.T) {
	p := fixturePlan(t)
	o := fixtureObservations()
	if p.CheckObservations(o) != nil {
		t.Fatal("positive observations rejected")
	}
	for _, index := range []int{0, 1} {
		rows := strings.Split(strings.TrimSuffix(string(observation(o, index)), "\n"), "\n")
		slices.Reverse(rows)
		replaceObservation(&o, index, []byte(strings.Join(rows, "\n")+"\n"))
	}
	for index := range 18 {
		b := observation(o, index)
		b = bytes.ReplaceAll(b, []byte("writer_test,migrator_test,postgres_test"), []byte("postgres_test,migrator_test,writer_test"))
		b = bytes.ReplaceAll(b, []byte("writer_test,migrator_test"), []byte("migrator_test,writer_test"))
		replaceObservation(&o, index, b)
	}
	if p.CheckObservations(o) != nil {
		t.Fatal("reordered observations rejected")
	}
	// Four-field empty groups are also valid observations; text files never
	// receive the helper-only three-field exception.
	o = fixtureObservations()
	o.Group = []byte(fixtureGroups)
	for j := range 6 {
		o.Groups[j] = append(bytes.TrimSuffix(o.Groups[j], []byte("\n")), ':', '\n')
	}
	if p.CheckObservations(o) != nil {
		t.Fatal("explicit empty-group field rejected")
	}
}

func TestObservationRejections(t *testing.T) {
	p := fixturePlan(t)
	for index := range 18 {
		t.Run(fmt.Sprintf("slot-%d", index), func(t *testing.T) {
			base := observation(fixtureObservations(), index)
			for _, bad := range [][]byte{
				nil, {}, []byte("\n"), bytes.TrimSuffix(base, []byte("\n")), append(bytes.Clone(base), '\n'),
				append([]byte("# comment\n"), base...), append(bytes.Clone(base), base...),
				bytes.ReplaceAll(base, []byte(":"), []byte(":extra:")), bytes.Repeat([]byte("x"), MaxBytes+1),
			} {
				o := fixtureObservations()
				replaceObservation(&o, index, bad)
				if p.CheckObservations(o) != ErrIdentity {
					t.Fatal("incomplete/malformed observation admitted")
				}
			}
		})
	}
	for _, tc := range []struct {
		name     string
		slot     int
		from, to string
	}{
		{"uid", 0, ":101:", ":104:"}, {"primary-gid", 0, ":101:201:", ":101:204:"},
		{"gecos", 0, ":Writer:", ":Stale:"}, {"home", 0, ":Writer:/var/empty:", ":Writer:/elsewhere:"},
		{"shell", 0, "Writer:/var/empty:/usr/sbin/nologin", "Writer:/var/empty:/bin/sh"},
		{"unrelated-row", 0, ":Other:", ":Stale:"}, {"unrelated-uid", 0, ":900:", ":904:"},
		{"selected-name", 0, "writer_test:", "writer_alias:"},
		{"group-name", 1, "other:*:", "other_alias:*:"}, {"group-password", 1, "other:*:", "other::"},
		{"group-gid", 1, ":901", ":904"}, {"group-members", 1, ":root\n", ":root,toor\n"},
		{"missing-user", 0, "unrelated:*:900:901:Other:/var/empty:/usr/sbin/nologin\n", ""},
		{"missing-group", 1, "other:*:901\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := fixtureObservations()
			replaceObservation(&o, tc.slot, bytes.ReplaceAll(observation(o, tc.slot), []byte(tc.from), []byte(tc.to)))
			if p.CheckObservations(o) != ErrIdentity {
				t.Fatal("stale/divergent observation admitted")
			}
		})
	}
	for slot := 2; slot < 18; slot++ {
		t.Run(fmt.Sprintf("wrong-keyed-row-%d", slot), func(t *testing.T) {
			o := fixtureObservations()
			if slot < 8 {
				replaceObservation(&o, slot, o.Accounts[(slot-2+2)%6])
			} else {
				replaceObservation(&o, slot, o.Groups[(slot-8+2)%10])
			}
			if p.CheckObservations(o) != ErrIdentity {
				t.Fatal("wrong keyed row admitted")
			}
		})
	}
}
