// SPDX-License-Identifier: BSD-3-Clause
package identity

import "strings"

// Counts is an aggregate diagnostic snapshot, with no names, IDs or credentials.
type Counts struct {
	Users            int `json:"users"`
	Roles            int `json:"roles"`
	AccessKeys       int `json:"access_keys"`
	LiveSessions     int `json:"live_sessions"`
	RetainedSessions int `json:"retained_sessions"`
}

// Counts does not reclaim sessions or change authorization state. Expired
// records can still occupy quota until an authorized AssumeRole sweeps them.
func (s *Store) Counts() Counts {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := Counts{Users: len(s.users), Roles: len(s.roles), AccessKeys: len(s.keys), RetainedSessions: len(s.sessions)}
	now := s.config.Clock()
	for _, session := range s.sessions {
		role := s.roles[strings.ToLower(session.roleName)]
		if role != nil && role.RoleID == session.principal.RoleID && now.Before(session.expires) {
			counts.LiveSessions++
		}
	}
	return counts
}
