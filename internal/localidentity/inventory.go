// SPDX-License-Identifier: BSD-3-Clause
// Package localidentity implements isolated M2 public inventory and policy
// comparisons. Supplied bytes and credentials never establish native custody.
package localidentity

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxBytes     = 1048576
	MaxLines     = 4096
	MaxLineBytes = 16384
	maxID        = 2147483647
)

var ErrIdentity = errors.New("local identity comparison rejected")

type account struct {
	name               string
	uid, gid           uint32
	gecos, home, shell string
}

type group struct {
	name, password string
	gid            uint32
	members        []string
}

// Inventory is an immutable parsed text snapshot, not installed authority.
// A zero value is invalid; no raw inventory is exposed through this type.
type Inventory struct {
	users   map[string]account
	groups  map[string]group
	members map[uint32]map[string]bool
	valid   bool
}

func (Inventory) String() string     { return "[local identity inventory redacted]" }
func (i Inventory) GoString() string { return i.String() }

// Read bounds each supplied reader independently. It opens no files and
// suppresses raw reader errors. Descriptor custody remains the caller's gate.
func Read(passwd, groups, nss io.Reader) (*Inventory, error) {
	var inputs [3][]byte
	for j, r := range []io.Reader{passwd, groups, nss} {
		if r == nil {
			return nil, ErrIdentity
		}
		b, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
		if err != nil || len(b) > MaxBytes {
			return nil, ErrIdentity
		}
		inputs[j] = b
	}
	return Parse(inputs[0], inputs[1], inputs[2])
}

// Parse checks complete public text files, including every unrelated row.
// Selected UID/GID uniqueness and membership are subsequently checked by Plan.
func Parse(passwd, groups, nss []byte) (*Inventory, error) {
	u, ok := parseAccounts(passwd, false)
	if !ok {
		return nil, ErrIdentity
	}
	g, ok := parseGroups(groups, false)
	if !ok || !parseNSS(nss) {
		return nil, ErrIdentity
	}
	for _, row := range g {
		for _, name := range row.members {
			if _, exists := u[name]; !exists {
				return nil, ErrIdentity
			}
		}
	}
	// Build membership once, including primary users, to avoid a quadratic
	// account scan for every group during policy comparison. Aliased GIDs union
	// their members; any selected GID alias is separately rejected by Plan.
	members := make(map[uint32]map[string]bool)
	add := func(gid uint32, name string) {
		if members[gid] == nil {
			members[gid] = make(map[string]bool)
		}
		members[gid][name] = true
	}
	for _, a := range u {
		add(a.gid, a.name)
	}
	for _, row := range g {
		for _, name := range row.members {
			add(row.gid, name)
		}
	}
	return &Inventory{users: u, groups: g, members: members, valid: true}, nil
}

func lines(b []byte) ([]string, bool) {
	if len(b) < 1 || len(b) > MaxBytes || b[len(b)-1] != '\n' ||
		!utf8.Valid(b) || bytes.Contains(b, []byte{0xef, 0xbb, 0xbf}) {
		return nil, false
	}
	for _, c := range b {
		if c == 127 || c < 32 && c != '\n' && c != '\t' {
			return nil, false
		}
	}
	rows := strings.Split(string(b[:len(b)-1]), "\n")
	if len(rows) > MaxLines {
		return nil, false
	}
	for _, row := range rows {
		if len(row)+1 > MaxLineBytes {
			return nil, false
		}
	}
	return rows, true
}

func parseAccounts(b []byte, observation bool) (map[string]account, bool) {
	rows, ok := lines(b)
	if !ok {
		return nil, false
	}
	result := make(map[string]account)
	for _, row := range rows {
		if row == "" || strings.HasPrefix(row, "#") {
			if observation {
				return nil, false
			}
			continue
		}
		p := strings.Split(row, ":")
		if len(p) != 7 || !nameOK(p[0]) || p[1] != "*" || strings.ContainsRune(row, '\t') {
			return nil, false
		}
		uid, a := id(p[2])
		gid, z := id(p[3])
		if !a || !z {
			return nil, false
		}
		if _, exists := result[p[0]]; exists {
			return nil, false
		}
		result[p[0]] = account{p[0], uid, gid, p[4], p[5], p[6]}
	}
	return result, true
}

func parseGroups(b []byte, observation bool) (map[string]group, bool) {
	rows, ok := lines(b)
	if !ok {
		return nil, false
	}
	result := make(map[string]group)
	for _, row := range rows {
		if row == "" || strings.HasPrefix(row, "#") {
			if observation {
				return nil, false
			}
			continue
		}
		p := strings.Split(row, ":")
		// FreeBSD getent emits no final colon when gr_mem is empty.
		if observation && len(p) == 3 {
			p = append(p, "")
		}
		if len(p) != 4 || !nameOK(p[0]) || p[1] != "" && p[1] != "*" ||
			strings.ContainsRune(row, '\t') {
			return nil, false
		}
		gid, ok := id(p[2])
		if !ok {
			return nil, false
		}
		if _, exists := result[p[0]]; exists {
			return nil, false
		}
		var members []string
		if p[3] != "" {
			members = strings.Split(p[3], ",")
			for _, name := range members {
				if !nameOK(name) {
					return nil, false
				}
			}
			slices.Sort(members)
			for j := 1; j < len(members); j++ {
				if members[j] == members[j-1] {
					return nil, false
				}
			}
		}
		result[p[0]] = group{p[0], p[1], gid, members}
	}
	return result, true
}

func parseNSS(b []byte) bool {
	rows, ok := lines(b)
	if !ok {
		return false
	}
	seen := make(map[string]bool)
	for _, row := range rows {
		row, _, _ = strings.Cut(row, "#")
		row = strings.Trim(row, " \t")
		if row == "" {
			continue
		}
		p := strings.Split(row, ":")
		if len(p) != 2 {
			return false
		}
		name := strings.Trim(p[0], " \t")
		if !databaseOK(name) || seen[name] {
			return false
		}
		seen[name] = true
		// Only ASCII space/HT delimit sources; Unicode whitespace is not NSS syntax.
		sources := strings.FieldsFunc(p[1], func(r rune) bool { return r == ' ' || r == '\t' })
		if len(sources) == 0 {
			return false
		}
		for _, source := range sources {
			if source != "files" && source != "dns" {
				return false
			}
		}
		if (name == "passwd" || name == "group") && (len(sources) != 1 || sources[0] != "files") {
			return false
		}
	}
	return seen["passwd"] && seen["group"]
}

func nameOK(s string) bool {
	if len(s) < 1 || len(s) > 32 || !(letter(s[0]) || s[0] == '_') {
		return false
	}
	for j := range s {
		c := s[j]
		if !(letter(c) || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func databaseOK(s string) bool {
	if len(s) == 0 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for j := range s {
		c := s[j]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func id(s string) (uint32, bool) {
	if len(s) == 0 || len(s) > 10 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for j := range s {
		if s[j] < '0' || s[j] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > maxID {
		return 0, false
	}
	return uint32(n), true
}
