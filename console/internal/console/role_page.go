// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

func (s *Server) role(w http.ResponseWriter, r *http.Request) {
	var name, csrf string
	if r.Method == http.MethodPost {
		values, ok := form(w, r, "csrf", "role_name")
		if !ok {
			safeError(w, 400, "Enter an explicit IAM role name.")
			return
		}
		name, csrf = values.Get("role_name"), values.Get("csrf")
	}
	record := s.lookup(r, true)
	if record == nil {
		clearCookie(w, sessionCookie)
		http.Redirect(w, r, "/signin", http.StatusSeeOther)
		return
	}
	record.mu.Lock()
	if !validTime(record, s.clock()) {
		s.revokeLocked(record)
		record.mu.Unlock()
		clearCookie(w, sessionCookie)
		safeError(w, 401, "Session expired. Sign in again.")
		return
	}
	if r.Method == http.MethodGet {
		defer record.mu.Unlock()
		s.render(w, 200, page{Title: "Find IAM role", CSRF: record.csrf, Identity: record.identity, RoleLookup: true})
		return
	}
	if !csrfOK(record, csrf) {
		record.mu.Unlock()
		safeError(w, 403, "Lookup form rejected.")
		return
	}
	decoded, decodeErr := url.QueryUnescape(name)
	if decodeErr != nil || !returnedUserNamePattern.MatchString(decoded) {
		record.mu.Unlock()
		safeError(w, 400, "Enter an explicit IAM role name.")
		return
	}
	name = decoded
	if record.busy {
		record.mu.Unlock()
		safeError(w, 503, "A session request is already active.")
		return
	}
	record.busy = true
	generation := record.generation
	credentials := record.credentials
	record.mu.Unlock()
	defer func() { record.mu.Lock(); record.busy = false; record.mu.Unlock() }()
	select {
	case s.outbound <- struct{}{}:
		defer func() { <-s.outbound }()
	default:
		safeError(w, 503, "Verification capacity reached.")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(record.ctx, cancel)
	defer stop()
	defer cancel()
	role, err := s.iam.readRole(ctx, credentials, name, s.clock())
	record.mu.Lock()
	defer record.mu.Unlock()
	now := s.clock()
	if !validTime(record, now) || record.generation != generation || ctx.Err() != nil {
		s.revokeLocked(record)
		clearCookie(w, sessionCookie)
		safeError(w, 401, "Session ended. Sign in again.")
		return
	}
	if errors.Is(err, errIAMAuthentication) || errors.Is(err, errIAMAccount) {
		s.revokeLocked(record)
		clearCookie(w, sessionCookie)
		safeError(w, 401, "IAM verification failed. Sign in again.")
		return
	}
	p := page{Title: "Find IAM role", CSRF: record.csrf, Identity: record.identity, RoleLookup: true, RoleName: name}
	status := 200
	switch {
	case err == nil:
		record.last = now
		p.Role, p.ReadAt = &role, now.UTC().Format(time.RFC3339)
	case errors.Is(err, errIAMDenied):
		status, p.Notice = 403, "Access to this IAM role was denied."
	case errors.Is(err, errIAMMissing):
		status, p.Notice = 404, "This IAM role is unavailable or was not found."
	default:
		status, p.Notice = 503, "Current IAM role data could not be verified. Try again later."
	}
	s.render(w, status, p)
}
