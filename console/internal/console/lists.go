// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const maxListPages = 64
const maxListHandles = 4
const maxListMarkerBytes = 256 << 10

// Cursors belong only to an original record. They contain no rows or authority.
type listCursor struct {
	role                           bool
	generation                     uint64
	account, prefix, after, marker string
	pages                          int
	history                        [][32]byte
}

type listPage struct {
	users  []User
	roles  []Role
	marker string
	last   string
}

type listView struct {
	Route, Prefix, Handle string
	Page                  int
	Role, Read, Limited   bool
	Users                 []User
	Roles                 []Role
}

func listOperation(role bool) (action, container, route, title string) {
	if role {
		return "ListRoles", "Roles", "/iam/roles", "IAM roles"
	}
	return "ListUsers", "Users", "/iam/users", "IAM users"
}

func listPrefix(value string) bool {
	if len(value) == 0 || len(value) > 512 || value[0] != '/' {
		return false
	}
	for _, b := range []byte(value) {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func listMarker(value string) bool {
	if len(value) == 0 || len(value) > 320 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r > 0xff {
			return false
		}
	}
	return true
}

func (c *iamClient) readList(ctx context.Context, credentials Credentials, role bool, prefix, marker, after string, now time.Time) (listPage, error) {
	if !credentials.valid() || !listPrefix(prefix) || marker != "" && !listMarker(marker) {
		return listPage{}, errIAMUnavailable
	}
	action, _, _, _ := listOperation(role)
	fields := url.Values{"PathPrefix": {prefix}, "MaxItems": {"50"}}
	if marker != "" {
		fields.Set("Marker", marker)
	}
	body, id, status, err := c.query(ctx, credentials, action, fields, now)
	if err != nil {
		return listPage{}, err
	}
	return parseList(body, id, c.account, role, prefix, after, status)
}

func parseList(body []byte, requestID, account string, role bool, prefix, after string, status int) (listPage, error) {
	empty := listPage{}
	if !requestIDPattern.MatchString(requestID) || !accountPattern.MatchString(account) || !listPrefix(prefix) || after != "" && !returnedUserNamePattern.MatchString(after) {
		return empty, errIAMUnavailable
	}
	action, container, _, _ := listOperation(role)
	root, err := readQueryXML(body, iamNamespace, action, container)
	if err != nil {
		return empty, errIAMUnavailable
	}
	if status != http.StatusOK {
		return empty, parseIAMError(root, body, requestID, status)
	}
	if root.name != action+"Response" || !shape(root, action+"Result", "ResponseMetadata") || !shape(root.children["ResponseMetadata"], "RequestId") {
		return empty, errIAMUnavailable
	}
	id, ok := queryLeaf(root.children["ResponseMetadata"].children["RequestId"], 32)
	result := root.children[action+"Result"]
	fields := []string{container, "IsTruncated"}
	if result.children["Marker"] != nil {
		fields = append(fields, "Marker")
	}
	if !ok || id != requestID || !shape(result, fields...) {
		return empty, errIAMUnavailable
	}
	rows := result.children[container]
	truncated, ok := queryLeaf(result.children["IsTruncated"], 5)
	if !ok || (truncated != "true" && truncated != "false") || rows == nil || len(rows.children) != 0 || len(rows.members) > 50 || strings.TrimSpace(rows.text.String()) != "" {
		return empty, errIAMUnavailable
	}
	page := listPage{}
	marker := result.children["Marker"]
	if truncated == "true" {
		if len(rows.members) == 0 || marker == nil || len(marker.children) != 0 || len(marker.members) != 0 || !listMarker(marker.text.String()) {
			return empty, errIAMUnavailable
		}
		page.marker = marker.text.String()
	} else if marker != nil {
		return empty, errIAMUnavailable
	}
	names, ids := map[string]bool{}, map[string]bool{}
	previous := after
	for _, member := range rows.members {
		var name, id, path string
		if role {
			r, err := projectRole(member, account)
			if err != nil {
				return empty, err
			}
			name, id, path = r.Name, r.ID, r.Path
			page.roles = append(page.roles, r)
		} else {
			u, err := projectUser(member, account)
			if err != nil {
				return empty, err
			}
			name, id, path = u.Name, u.ID, u.Path
			page.users = append(page.users, u)
		}
		folded := strings.ToLower(name)
		if name <= previous || names[folded] || ids[id] || !strings.HasPrefix(path, prefix) {
			return empty, errIAMUnavailable
		}
		names[folded], ids[id], previous = true, true, name
	}
	page.last = previous
	return page, nil
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, role, next bool) {
	_, _, route, title := listOperation(role)
	if next && r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		safeError(w, 405, "Use the list form.")
		return
	}
	var raw, csrf string
	if r.Method == http.MethodPost {
		field := "path_prefix"
		if next {
			field = "page_handle"
		}
		values, ok := form(w, r, "csrf", field)
		if !ok {
			safeError(w, 400, "List form rejected.")
			return
		}
		raw, csrf = values.Get(field), values.Get("csrf")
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
	p := page{Title: title, CSRF: record.csrf, Identity: record.identity, List: &listView{Route: route, Prefix: "/", Role: role}}
	if r.Method == http.MethodGet {
		defer record.mu.Unlock()
		s.render(w, 200, p)
		return
	}
	if !csrfOK(record, csrf) {
		record.mu.Unlock()
		safeError(w, 403, "List form rejected.")
		return
	}
	value, err := url.QueryUnescape(raw)
	cursor := listCursor{role: role, generation: record.generation, account: s.config.Account, prefix: value}
	if next {
		var found bool
		cursor, found = record.cursors[value]
		if !found || cursor.role != role || cursor.generation != record.generation || cursor.account != s.config.Account {
			err = errIAMUnavailable
		}
	} else if !listPrefix(value) {
		err = errIAMUnavailable
	}
	if err != nil {
		record.mu.Unlock()
		safeError(w, 400, "List form rejected. Start a fresh list.")
		return
	}
	if record.busy {
		record.mu.Unlock()
		safeError(w, 503, "A session request is already active.")
		return
	}
	select {
	case s.outbound <- struct{}{}:
	default:
		record.mu.Unlock()
		safeError(w, 503, "Verification capacity reached.")
		return
	}
	// Dispatch linearization: neither invalid input nor capacity refusal consumes.
	if next {
		delete(record.cursors, value)
	} else {
		for handle, old := range record.cursors {
			if old.role == role {
				delete(record.cursors, handle)
			}
		}
	}
	record.busy = true
	credentials := record.credentials
	record.mu.Unlock()
	defer func() {
		<-s.outbound
		record.mu.Lock()
		record.busy = false
		record.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(record.ctx, cancel)
	defer stop()
	defer cancel()
	result, err := s.iam.readList(ctx, credentials, role, cursor.prefix, cursor.marker, cursor.after, s.clock())
	record.mu.Lock()
	defer record.mu.Unlock()
	now := s.clock()
	if !validTime(record, now) || record.generation != cursor.generation || ctx.Err() != nil {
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
	p.List.Prefix = cursor.prefix
	status := 200
	if err == nil && result.marker != "" {
		digest := sha256.Sum256([]byte(result.marker))
		for _, old := range cursor.history {
			if old == digest {
				err = errIAMUnavailable
			}
		}
		if err == nil && cursor.pages+1 < maxListPages {
			markerBytes := len(result.marker)
			for _, old := range record.cursors {
				markerBytes += len(old.marker)
			}
			if len(record.cursors) >= maxListHandles || markerBytes > maxListMarkerBytes {
				err = errIAMUnavailable
			} else {
				handle, tokenErr := token()
				_, collision := record.cursors[handle]
				if tokenErr != nil || collision {
					err = errIAMUnavailable
				} else {
					if record.cursors == nil {
						record.cursors = map[string]listCursor{}
					}
					cursor.marker, cursor.after, cursor.pages = result.marker, result.last, cursor.pages+1
					cursor.history = append(cursor.history, digest)
					record.cursors[handle], p.List.Handle = cursor, handle
				}
			}
		} else if err == nil {
			p.List.Limited = true
		}
	}
	switch {
	case err == nil:
		record.last = now
		p.ReadAt = now.UTC().Format(time.RFC3339)
		p.List.Read, p.List.Users, p.List.Roles = true, result.users, result.roles
		// A stored next cursor already advanced its count; a final page did not.
		p.List.Page = cursor.pages
		if p.List.Handle == "" {
			p.List.Page++
		}
	case errors.Is(err, errIAMDenied):
		status, p.Notice = 403, "Access to this IAM list was denied."
	default:
		status, p.Notice = 503, "Current IAM list data could not be verified. Start a fresh list."
	}
	if !s.render(w, status, p) && p.List.Handle != "" {
		delete(record.cursors, p.List.Handle)
	}
}
