// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"bytes"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func FuzzInventory(f *testing.F) {
	f.Add([]byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS))
	f.Add([]byte(fixturePasswd), []byte(fixtureGroups), []byte("passwd: compat\ngroup: files\n"))
	f.Add([]byte(strings.ReplaceAll(fixturePasswd, ":900:901:", ":900:301:")), []byte(fixtureGroups), []byte(fixtureNSS))
	f.Add([]byte(fixturePasswd+"alias_test:*:101:901:Alias::\n"), []byte(fixtureGroups), []byte(fixtureNSS))
	c := config(f)
	f.Fuzz(func(t *testing.T, passwd, groups, nss []byte) {
		i, err := Parse(passwd, groups, nss)
		if err != nil {
			if err != ErrIdentity || i != nil {
				t.Fatal("nonfixed/partial inventory rejection")
			}
			return
		}
		if i == nil || len(passwd) > MaxBytes || len(groups) > MaxBytes || len(nss) > MaxBytes {
			t.Fatal("unbounded inventory admission")
		}
		r, err := Read(bytes.NewReader(passwd), bytes.NewReader(groups), bytes.NewReader(nss))
		if err != nil || !reflect.DeepEqual(i, r) {
			t.Fatal("byte/stream mismatch")
		}
		p, err := i.Plan(c)
		want := policyOracle(passwd, groups)
		if want != (err == nil) {
			t.Fatal("primary/explicit membership policy oracle mismatch")
		}
		if err != nil {
			if err != ErrIdentity || p != nil {
				t.Fatal("nonfixed/partial policy rejection")
			}
			return
		}
		e, err := p.Expectations()
		if err != nil {
			t.Fatal("accepted plan missing expectations")
		}
		again, err := r.Plan(c)
		if err != nil {
			t.Fatal("stream policy changed")
		}
		e2, err := again.Expectations()
		if err != nil || e != e2 {
			t.Fatal("unstable expectations")
		}
	})
}

// Independent policy oracle over admitted text: collect rows with split fields,
// then compare sorted name lists rather than the product's cached union maps.
func policyOracle(passwd, groups []byte) bool {
	var users, grps [][]string
	for _, row := range strings.Split(strings.TrimSuffix(string(passwd), "\n"), "\n") {
		if row != "" && !strings.HasPrefix(row, "#") {
			users = append(users, strings.Split(row, ":"))
		}
	}
	for _, row := range strings.Split(strings.TrimSuffix(string(groups), "\n"), "\n") {
		if row != "" && !strings.HasPrefix(row, "#") {
			grps = append(grps, strings.Split(row, ":"))
		}
	}
	var chosen [3][]string
	for j, uid := range []string{"101", "102", "103"} {
		count := 0
		for _, u := range users {
			if u[2] == uid {
				chosen[j] = u
				count++
			}
		}
		if count != 1 {
			return false
		}
	}
	gids := []string{chosen[0][3], chosen[1][3], chosen[2][3], "301", "302"}
	for j, gid := range gids {
		if gid == "0" || slices.Contains(gids[:j], gid) {
			return false
		}
		count := 0
		var got []string
		for _, g := range grps {
			if g[2] == gid {
				count++
				if g[3] != "" {
					got = append(got, strings.Split(g[3], ",")...)
				}
			}
		}
		if count != 1 {
			return false
		}
		for _, u := range users {
			if u[3] == gid {
				got = append(got, u[0])
			}
		}
		slices.Sort(got)
		got = slices.Compact(got)
		var want []string
		if j < 3 {
			want = []string{chosen[j][0]}
		} else {
			want = []string{chosen[0][0], chosen[1][0]}
			if j == 4 {
				want = append(want, chosen[2][0])
			}
		}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			return false
		}
	}
	for j, u := range chosen {
		for _, g := range grps {
			member := g[2] == u[3] || slices.Contains(strings.Split(g[3], ","), u[0])
			if member && g[2] != u[3] && g[2] != "302" && (j == 2 || g[2] != "301") {
				return false
			}
		}
	}
	return true
}

func FuzzObservations(f *testing.F) {
	o := fixtureObservations()
	for slot := range 18 {
		f.Add(uint8(slot), bytes.Clone(observation(o, slot)))
	}
	f.Add(uint8(0), []byte("root:*:0:0:Root:/root:/bin/sh\n"))
	f.Add(uint8(1), []byte("other:*:901\n"))
	f.Add(uint8(2), []byte("writer_test:*:101:201:Stale:/var/empty:/usr/sbin/nologin\n"))
	f.Add(uint8(255), bytes.Clone(o.Accounts[0]))
	p := fixturePlan(f)
	f.Fuzz(func(t *testing.T, slot uint8, b []byte) {
		index := int(slot) % 18
		o := fixtureObservations()
		replaceObservation(&o, index, b)
		err := p.CheckObservations(o)
		if p.CheckObservation(index, b) != err {
			t.Fatal("single/complete observation comparison mismatch")
		}
		if slot >= 18 && p.CheckObservation(int(slot), b) != ErrIdentity {
			t.Fatal("unknown observation slot admitted")
		}
		group := index == 1 || index >= 8
		got, ok := observationOracle(b, group)
		want, valid := observationOracle(observation(fixtureObservations(), index), group)
		if !valid {
			t.Fatal("oracle fixture invalid")
		}
		matches := ok && slices.Equal(got, want)
		if matches != (err == nil) {
			t.Fatal("complete/keyed observation oracle mismatch")
		}
		if err != nil && err != ErrIdentity {
			t.Fatal("nonfixed observation rejection")
		}
	})
}

// Independent known-fixture oracle: sort canonical full rows, including sorted
// group member fields. Exact expected strings reject alternate numeric forms,
// duplicate names/members, stale metadata and missing/extra observations.
func observationOracle(b []byte, group bool) ([]string, bool) {
	if len(b) == 0 || len(b) > 1048576 || b[len(b)-1] != '\n' {
		return nil, false
	}
	rows := strings.Split(string(b[:len(b)-1]), "\n")
	if len(rows) > 4096 {
		return nil, false
	}
	seen := map[string]bool{}
	for j, row := range rows {
		if len(row)+1 > 16384 {
			return nil, false
		}
		fields := strings.Split(row, ":")
		if group {
			if len(fields) == 3 {
				fields = append(fields, "")
			}
			if len(fields) != 4 {
				return nil, false
			}
			if fields[3] != "" {
				members := strings.Split(fields[3], ",")
				slices.Sort(members)
				for k, name := range members {
					if name == "" || k > 0 && name == members[k-1] {
						return nil, false
					}
				}
				fields[3] = strings.Join(members, ",")
			}
		} else if len(fields) != 7 {
			return nil, false
		}
		if seen[fields[0]] {
			return nil, false
		}
		seen[fields[0]] = true
		// Check both IDs independently of product numeric parsing.
		limit := 4
		if group {
			limit = 3
		}
		for k := 2; k < limit; k++ {
			n, err := strconv.ParseUint(fields[k], 10, 31)
			if err != nil || strconv.FormatUint(n, 10) != fields[k] {
				return nil, false
			}
		}
		rows[j] = strings.Join(fields, ":")
	}
	slices.Sort(rows)
	return rows, true
}
