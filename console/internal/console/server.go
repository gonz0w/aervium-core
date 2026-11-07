// SPDX-License-Identifier: BSD-3-Clause
// Package console implements bounded, script-free identity and IAM metadata reads.
package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const sessionCookie = "__Host-aervium-session"
const preauthCookie = "__Host-aervium-preauth"
const maxRecords = 128
const idleLimit = 5 * time.Minute
const absoluteLimit = 15 * time.Minute
const preauthLimit = 2 * time.Minute

// Config is operator-owned; none of these values come from browser input.
type Config struct {
	Origin, STSOrigin, IAMOrigin, Account, Environment string
	Roots                                              *x509.CertPool
}

type record struct {
	mu                           sync.Mutex
	key                          [32]byte
	csrf                         string
	created, last                time.Time
	authenticated, revoked, busy bool
	generation                   uint64
	credentials                  Credentials
	identity                     Identity
	ctx                          context.Context
	cancel                       context.CancelFunc
	cursors                      map[string]listCursor
}

// Server owns no background worker or persistent credential state.
type Server struct {
	config             Config
	origin             *url.URL
	api                *identityClient
	iam                *iamClient
	ctx                context.Context
	cancel             context.CancelFunc
	clock              func() time.Time
	mu                 sync.Mutex
	sessions, preauth  map[[32]byte]*record
	pending            int
	closed             bool
	outbound, handlers chan struct{}
}

func New(config Config) (*Server, error) {
	origin, err := httpsOrigin(config.Origin)
	if err != nil {
		return nil, err
	}
	// Browser origin serialization drops the HTTPS default port and converts
	// numeric addresses. Reject spellings that cannot match our exact request
	// checks; do not rewrite trusted configuration or relax request admission.
	if port := origin.Port(); port == "443" || (len(port) > 1 && port[0] == '0') {
		return nil, errors.New("canonical Console port required; omit default 443")
	}
	host := origin.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		canonical := address.String()
		if address.Is4In6() {
			// Browsers serialize mapped IPv6 in hexadecimal rather than the
			// dotted decimal suffix produced by netip.Addr.String.
			b := address.As16()
			canonical = "::ffff:" + strconv.FormatUint(uint64(b[12])<<8|uint64(b[13]), 16) + ":" +
				strconv.FormatUint(uint64(b[14])<<8|uint64(b[15]), 16)
		}
		if address.Is6() {
			canonical = "[" + canonical + "]"
		}
		if port := origin.Port(); port != "" {
			canonical += ":" + port
		}
		if origin.Host != canonical {
			return nil, errors.New("canonical Console IP address required")
		}
	} else {
		last := host[strings.LastIndexByte(host, '.')+1:]
		// Browser URL parsing treats a numeric final label as IPv4, including
		// shortened, integer, octal and hexadecimal forms. Only the ordinary
		// canonical dotted form admitted by netip above can be used here.
		numeric := strings.Trim(last, "0123456789") == "" ||
			(strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "")
		if numeric || strings.ContainsAny(host, "[]:") || strings.ContainsAny(origin.Host, "[]") {
			return nil, errors.New("canonical Console hostname or IP address required")
		}
	}
	if len(config.Environment) == 0 || len(config.Environment) > 128 || strings.ContainsAny(config.Environment, "\r\n\x00") {
		return nil, errors.New("an explicit bounded environment label is required")
	}
	api, err := newIdentityClient(config.STSOrigin, config.Account, config.Roots)
	if err != nil {
		return nil, err
	}
	var iam *iamClient
	if config.IAMOrigin != "" {
		iam, err = newIAMClient(config.IAMOrigin, config.Account, config.Roots)
		if err != nil {
			return nil, err
		}
	}
	// Detach caller-owned trust configuration; later changes require restart.
	config.Roots = nil
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{config: config, origin: origin, api: api, iam: iam, ctx: ctx, cancel: cancel, clock: time.Now, sessions: map[[32]byte]*record{}, preauth: map[[32]byte]*record{}, outbound: make(chan struct{}, 8), handlers: make(chan struct{}, 16)}, nil
}

// HTTPServer supplies the mandatory connection/header/read/write ceilings.
// Call ServeTLS with separately supplied operator certificates; never Serve HTTP.
func (s *Server) HTTPServer(address string) *http.Server {
	return &http.Server{Addr: address, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
}

// Close invalidates all local records; it never revokes upstream credentials.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	records := make([]*record, 0, len(s.sessions)+len(s.preauth))
	for _, m := range []map[[32]byte]*record{s.sessions, s.preauth} {
		for _, r := range m {
			records = append(records, r)
		}
	}
	s.mu.Unlock()
	// Initial sign-in has already consumed its pre-auth record. Cancel its
	// pending API work independently of records still present in the maps.
	s.cancel()
	for _, r := range records {
		r.mu.Lock()
		s.revokeLocked(r)
		r.mu.Unlock()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	select {
	case s.handlers <- struct{}{}:
		defer func() { <-s.handlers }()
	default:
		safeError(w, 503, "Console capacity reached.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	controller := http.NewResponseController(w)
	for _, err := range []error{controller.SetReadDeadline(time.Now().Add(10 * time.Second)), controller.SetWriteDeadline(time.Now().Add(10 * time.Second))} {
		if err != nil && !errors.Is(err, http.ErrNotSupported) {
			safeError(w, 503, "Console unavailable.")
			return
		}
	}
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS12 || r.Host != s.origin.Host ||
		(r.TLS.ServerName != s.origin.Hostname() && !(net.ParseIP(s.origin.Hostname()) != nil && r.TLS.ServerName == "")) {
		safeError(w, 421, "Use the configured HTTPS Console origin.")
		return
	}
	headerBytes := len(r.Host) + len(r.RequestURI)
	for k, vs := range r.Header {
		for _, v := range vs {
			headerBytes += len(k) + len(v) + 4
		}
	}
	if headerBytes > 16<<10 || r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.IsAbs() || r.Header.Get("Upgrade") != "" {
		safeError(w, 400, "Unsupported request.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		safeError(w, 405, "Unsupported method.")
		return
	}
	if r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		safeError(w, 400, "GET bodies are unsupported.")
		return
	}
	if r.Method == http.MethodPost && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.config.Origin) {
		safeError(w, 403, "Form origin rejected.")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/style.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = io.WriteString(w, stylesheet)
	case r.Method == http.MethodGet && r.URL.Path == "/signin":
		s.entry(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/signin":
		s.signin(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/":
		s.identity(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/logout":
		s.logout(w, r)
	case s.iam != nil && r.URL.Path == "/iam/user":
		s.user(w, r)
	case s.iam != nil && r.URL.Path == "/iam/role":
		s.role(w, r)
	case s.iam != nil && (r.URL.Path == "/iam/users" || r.URL.Path == "/iam/users/next"):
		s.list(w, r, false, r.URL.Path == "/iam/users/next")
	case s.iam != nil && (r.URL.Path == "/iam/roles" || r.URL.Path == "/iam/roles/next"):
		s.list(w, r, true, r.URL.Path == "/iam/roles/next")
	default:
		safeError(w, 404, "Page unavailable.")
	}
}

func securityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'")
}

func safeError(w http.ResponseWriter, status int, message string) { http.Error(w, message, status) }
func token() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func setCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/"})
}
func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: -1})
}

func cookieKey(r *http.Request, name string) ([32]byte, bool) {
	var empty [32]byte
	var value string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			count++
			value = c.Value
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if count != 1 || err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return empty, false
	}
	return sha256.Sum256([]byte(value)), true
}

func (s *Server) lookup(r *http.Request, auth bool) *record {
	name := preauthCookie
	if auth {
		name = sessionCookie
	}
	key, ok := cookieKey(r, name)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if auth {
		return s.sessions[key]
	}
	return s.preauth[key]
}

func validTime(r *record, now time.Time) bool {
	if r.revoked || now.IsZero() || now.Before(r.created) || now.Before(r.last) || now.UTC().Before(r.created.UTC()) || now.UTC().Before(r.last.UTC()) {
		return false
	}
	if !r.authenticated {
		return now.Sub(r.created) < preauthLimit
	}
	return now.Sub(r.created) < absoluteLimit && now.Sub(r.last) < idleLimit
}

// The record lock is also the response-admission lock. Store lookup never holds
// the map mutex while acquiring a record lock, avoiding inverted lock order.
func (s *Server) revokeLocked(r *record) {
	if r.revoked {
		return
	}
	r.revoked = true
	r.generation++
	r.credentials = Credentials{}
	r.identity = Identity{}
	r.csrf = ""
	r.cursors = nil
	r.cancel()
	s.mu.Lock()
	delete(s.sessions, r.key)
	delete(s.preauth, r.key)
	s.mu.Unlock()
}

func (s *Server) reap() {
	s.mu.Lock()
	var records []*record
	for _, m := range []map[[32]byte]*record{s.sessions, s.preauth} {
		for _, r := range m {
			records = append(records, r)
		}
	}
	s.mu.Unlock()
	now := s.clock()
	for _, r := range records {
		if r.mu.TryLock() {
			if !validTime(r, now) {
				s.revokeLocked(r)
			}
			r.mu.Unlock()
		}
	}
}

func (s *Server) allocate(auth bool, c Credentials) (*record, string, error) {
	id, err := token()
	if err != nil {
		return nil, "", err
	}
	csrf, err := token()
	if err != nil {
		return nil, "", err
	}
	now := s.clock()
	if now.IsZero() {
		return nil, "", errors.New("invalid clock")
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &record{key: sha256.Sum256([]byte(id)), csrf: csrf, created: now, last: now, authenticated: auth, generation: 1, credentials: c, ctx: ctx, cancel: cancel}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.preauth
	if auth {
		m = s.sessions
	}
	if s.closed || len(m) >= maxRecords || m[r.key] != nil {
		cancel()
		return nil, "", errors.New("capacity reached")
	}
	m[r.key] = r
	return r, id, nil
}

func csrfOK(r *record, value string) bool {
	if len(value) != 43 {
		return false
	}
	a := sha256.Sum256([]byte(value))
	b := sha256.Sum256([]byte(r.csrf))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func form(w http.ResponseWriter, r *http.Request, names ...string) (url.Values, bool) {
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Encoding") != "" || len(r.Header.Values("Content-Encoding")) > 1 {
		return nil, false
	}
	media, attrs, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || (len(attrs) > 0 && (len(attrs) != 1 || !strings.EqualFold(attrs["charset"], "utf-8"))) {
		return nil, false
	}
	if r.ContentLength > 16<<10 {
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		return nil, false
	}
	// Validate the bounded field structure and decode only the CSRF value here.
	// Credential decoding follows successful Origin/token authentication.
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}
	values := make(url.Values, len(names))
	for _, pair := range strings.Split(string(body), "&") {
		rawName, rawValue, found := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(rawName)
		if !found || err != nil || !allowed[name] || len(values[name]) != 0 || rawValue == "" {
			return nil, false
		}
		value := rawValue
		if name == "csrf" {
			value, err = url.QueryUnescape(rawValue)
			if err != nil {
				return nil, false
			}
		}
		values[name] = []string{value}
	}
	if len(values) != len(names) {
		return nil, false
	}
	return values, true
}

func (s *Server) entry(w http.ResponseWriter, r *http.Request) {
	if record := s.lookup(r, true); record != nil {
		record.mu.Lock()
		valid := validTime(record, s.clock())
		if !valid {
			s.revokeLocked(record)
		}
		record.mu.Unlock()
		if valid {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		clearCookie(w, sessionCookie)
	}
	s.reap()
	if previous := s.lookup(r, false); previous != nil {
		previous.mu.Lock()
		s.revokeLocked(previous)
		previous.mu.Unlock()
	}
	record, id, err := s.allocate(false, Credentials{})
	if err != nil {
		safeError(w, 503, "Sign-in capacity reached.")
		return
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	if !validTime(record, s.clock()) || r.Context().Err() != nil {
		s.revokeLocked(record)
		safeError(w, 503, "Sign-in unavailable.")
		return
	}
	setCookie(w, preauthCookie, id)
	if !s.render(w, 200, page{Title: "Sign in", CSRF: record.csrf, Entry: true}) {
		s.revokeLocked(record)
	}
}

func (s *Server) signin(w http.ResponseWriter, r *http.Request) {
	values, ok := form(w, r, "csrf", "access_key", "secret", "session_token")
	if !ok {
		safeError(w, 400, "Invalid sign-in form.")
		return
	}
	pre := s.lookup(r, false)
	if pre == nil {
		safeError(w, 403, "Sign-in form expired.")
		return
	}
	started := s.clock()
	pre.mu.Lock()
	if !validTime(pre, started) || !csrfOK(pre, values.Get("csrf")) {
		pre.mu.Unlock()
		safeError(w, 403, "Sign-in form rejected.")
		return
	}
	s.revokeLocked(pre)
	pre.mu.Unlock()
	clearCookie(w, preauthCookie)
	decoded := make([]string, 3)
	for i, name := range []string{"access_key", "secret", "session_token"} {
		var err error
		decoded[i], err = url.QueryUnescape(values.Get(name))
		if err != nil {
			safeError(w, 400, "Invalid credential encoding. Start a new sign-in.")
			return
		}
	}
	credentials := Credentials{decoded[0], decoded[1], decoded[2]}
	if !credentials.valid() {
		safeError(w, 400, "Temporary role credentials required.")
		return
	}
	s.reap()
	s.mu.Lock()
	if s.closed || len(s.sessions)+s.pending >= maxRecords {
		s.mu.Unlock()
		safeError(w, 503, "Sign-in capacity reached.")
		return
	}
	s.pending++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.pending--; s.mu.Unlock() }()
	select {
	case s.outbound <- struct{}{}:
		defer func() { <-s.outbound }()
	default:
		safeError(w, 503, "Verification capacity reached.")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	defer cancel()
	// AfterFunc schedules asynchronously when Close preceded registration.
	if s.ctx.Err() != nil {
		cancel()
	}
	identity, err := s.api.read(ctx, credentials, s.clock())
	if err != nil || ctx.Err() != nil || s.clock().Before(started) {
		safeError(w, 503, "Identity could not be verified. Start a new sign-in.")
		return
	}
	record, id, err := s.allocate(true, credentials)
	if err != nil {
		safeError(w, 503, "Sign-in capacity reached.")
		return
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	if !validTime(record, s.clock()) || r.Context().Err() != nil {
		s.revokeLocked(record)
		safeError(w, 401, "Sign-in required.")
		return
	}
	record.identity = identity
	setCookie(w, sessionCookie, id)
	if !s.render(w, 200, page{Title: "Caller identity", CSRF: record.csrf, Identity: identity}) {
		s.revokeLocked(record)
	}
}

func (s *Server) identity(w http.ResponseWriter, r *http.Request) {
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
	if record.busy {
		record.mu.Unlock()
		safeError(w, 503, "An identity request is already active.")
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
	identity, err := s.api.read(ctx, credentials, s.clock())
	record.mu.Lock()
	defer record.mu.Unlock()
	now := s.clock()
	if !validTime(record, now) || record.generation != generation || ctx.Err() != nil {
		s.revokeLocked(record)
		clearCookie(w, sessionCookie)
		safeError(w, 401, "Session ended. Sign in again.")
		return
	}
	if err != nil || identity != record.identity {
		s.revokeLocked(record)
		clearCookie(w, sessionCookie)
		safeError(w, 503, "Identity unavailable. Sign in again.")
		return
	}
	record.last = now
	s.render(w, 200, page{Title: "Caller identity", CSRF: record.csrf, Identity: identity})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	values, ok := form(w, r, "csrf")
	if !ok {
		safeError(w, 400, "Invalid logout form.")
		return
	}
	record := s.lookup(r, true)
	if record == nil {
		clearCookie(w, sessionCookie)
		safeError(w, 401, "Sign-in required.")
		return
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	if !validTime(record, s.clock()) {
		s.revokeLocked(record)
		clearCookie(w, sessionCookie)
		safeError(w, 401, "Session ended.")
		return
	}
	if !csrfOK(record, values.Get("csrf")) {
		safeError(w, 403, "Logout form rejected.")
		return
	}
	s.revokeLocked(record)
	clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

type page struct {
	Title, CSRF, Environment, Account  string
	Entry                              bool
	Identity                           Identity
	IAMEnabled, Lookup, RoleLookup     bool
	UserName, RoleName, Notice, ReadAt string
	User                               *User
	Role                               *Role
	List                               *listView
}

var document = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{{.Title}} · Aervium</title><link rel="stylesheet" href="/style.css"></head>
<body><header><a href="/">Aervium</a><span>{{.Environment}} · {{.Account}} · us-east-1</span></header>
<main><h1>{{.Title}}</h1><p class="notice">Browser/native beta qualification remains open.</p>
{{if .Entry}}<p>Use separately issued, scoped temporary role credentials. SSO/MFA integration follows beta. Issuer security requirements still apply.</p>
<form method="post" action="/signin" autocomplete="off"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="access">Temporary access key ID</label><input id="access" name="access_key" type="password" maxlength="128" autocomplete="off" required>
<label for="secret">Secret access key</label><input id="secret" name="secret" type="password" maxlength="8192" autocomplete="off" required>
<label for="token">Session token</label><input id="token" name="session_token" type="password" maxlength="8192" autocomplete="off" required>
<button type="submit">Verify identity and sign in</button></form>
{{else}}<dl><dt>Account</dt><dd>{{.Identity.Account}}</dd><dt>Caller ARN</dt><dd>{{.Identity.ARN}}</dd><dt>Caller ID</dt><dd>{{.Identity.UserID}}</dd></dl>
<nav aria-label="Identity"><a href="/">Read caller identity</a>{{if .IAMEnabled}} · <a href="/iam/user">Find IAM user</a> · <a href="/iam/role">Find IAM role</a> · <a href="/iam/users">IAM users</a> · <a href="/iam/roles">IAM roles</a>{{end}}</nav>
{{if .Lookup}}<p>Request one user by name. The IAM service decides whether this session may read it.</p>
<form method="post" action="/iam/user"><input type="hidden" name="csrf" value="{{.CSRF}}"><label for="user-name">IAM user name</label><input id="user-name" name="user_name" maxlength="128" value="{{.UserName}}" autocomplete="off" required><button type="submit">Find user</button></form>
{{if .Notice}}<p role="status">{{.Notice}}</p>{{end}}
{{if .User}}<h2>{{.User.Name}}</h2><p>Read at <time>{{.ReadAt}}</time></p><dl><dt>User name</dt><dd>{{.User.Name}}</dd><dt>User ID</dt><dd>{{.User.ID}}</dd><dt>ARN</dt><dd>{{.User.ARN}}</dd><dt>Path</dt><dd>{{.User.Path}}</dd><dt>Created</dt><dd>{{.User.Created}}</dd></dl>{{end}}
{{else if .RoleLookup}}<p>Request one role by name. The IAM service decides whether this session may read it.</p>
<form method="post" action="/iam/role"><input type="hidden" name="csrf" value="{{.CSRF}}"><label for="role-name">IAM role name</label><input id="role-name" name="role_name" maxlength="64" value="{{.RoleName}}" autocomplete="off" required><button type="submit">Find role</button></form>
{{if .Notice}}<p role="status">{{.Notice}}</p>{{end}}
{{if .Role}}<h2>{{.Role.Name}}</h2><p>Read at <time>{{.ReadAt}}</time></p><dl><dt>Role name</dt><dd>{{.Role.Name}}</dd><dt>Role ID</dt><dd>{{.Role.ID}}</dd><dt>ARN</dt><dd>{{.Role.ARN}}</dd><dt>Path</dt><dd>{{.Role.Path}}</dd><dt>Created</dt><dd>{{.Role.Created}}</dd><dt>Maximum session duration (seconds)</dt><dd>{{.Role.MaxSessionDuration}}</dd>{{if .Role.Description}}<dt>Description</dt><dd class="description">{{.Role.Description}}</dd>{{end}}</dl><p>The maximum duration is role configuration, not this credential's expiry or the Console session lifetime.</p>{{end}}
{{else if .List}}<p>Request one page using an explicit path prefix. The IAM service decides whether this session may list these resources.</p>
<form method="post" action="{{.List.Route}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><label for="path-prefix">Path prefix</label><input id="path-prefix" name="path_prefix" maxlength="512" value="{{.List.Prefix}}" autocomplete="off" required><button type="submit">Start a fresh list</button></form>
{{if .Notice}}<p role="status">{{.Notice}}</p>{{end}}
{{if .List.Read}}<p>Read at <time>{{.ReadAt}}</time>. Page {{.List.Page}}, prefix <code>{{.List.Prefix}}</code>. Live pages are not a snapshot or a total inventory count.</p>
{{if .List.Role}}{{if .List.Roles}}<div class="table-scroll" role="region" aria-label="IAM roles" tabindex="0"><table><caption>Current IAM role page</caption><thead><tr><th scope="col">Role name</th><th scope="col">Role ID</th><th scope="col">ARN</th><th scope="col">Path</th><th scope="col">Created</th><th scope="col">Maximum session duration (seconds)</th><th scope="col">Description</th><th scope="col">Metadata</th></tr></thead><tbody>{{range .List.Roles}}<tr><th scope="row">{{.Name}}</th><td>{{.ID}}</td><td>{{.ARN}}</td><td>{{.Path}}</td><td>{{.Created}}</td><td>{{.MaxSessionDuration}}</td><td class="description">{{if .Description}}{{.Description}}{{else}}—{{end}}</td><td><form class="row-lookup" method="post" action="/iam/role"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="role_name" value="{{.Name}}"><button type="submit">Read role {{.Name}} metadata</button></form></td></tr>{{end}}</tbody></table></div><p>The maximum duration is role configuration, not this credential's expiry or the Console session lifetime.</p>{{else}}<p>No roles on this page.</p>{{end}}
{{else}}{{if .List.Users}}<div class="table-scroll" role="region" aria-label="IAM users" tabindex="0"><table><caption>Current IAM user page</caption><thead><tr><th scope="col">User name</th><th scope="col">User ID</th><th scope="col">ARN</th><th scope="col">Path</th><th scope="col">Created</th><th scope="col">Metadata</th></tr></thead><tbody>{{range .List.Users}}<tr><th scope="row">{{.Name}}</th><td>{{.ID}}</td><td>{{.ARN}}</td><td>{{.Path}}</td><td>{{.Created}}</td><td><form class="row-lookup" method="post" action="/iam/user"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="user_name" value="{{.Name}}"><button type="submit">Read user {{.Name}} metadata</button></form></td></tr>{{end}}</tbody></table></div>{{else}}<p>No users on this page.</p>{{end}}{{end}}
{{if .List.Limited}}<p role="status">Console pagination limit reached (64 pages). The upstream list remains truncated; this is not a complete inventory. Use an explicit narrower prefix to start a fresh list.</p>{{end}}
{{if .List.Handle}}<form method="post" action="{{.List.Route}}/next"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="page_handle" value="{{.List.Handle}}"><button type="submit">Next page</button></form>{{end}}{{end}}
{{else}}<p>This identity read grants no IAM permission.{{if not .IAMEnabled}} IAM metadata reads are not configured.{{end}} Other services are unavailable.</p>{{end}}
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Sign out</button></form>{{end}}
<p>Sign out ends Console access only. Upstream temporary credentials remain valid until their own expiry or supported administrative revocation. Never submit long-lived keys.</p>
</main></body></html>`))

func (s *Server) render(w http.ResponseWriter, status int, p page) bool {
	p.Environment = s.config.Environment
	p.Account = s.config.Account
	p.IAMEnabled = s.iam != nil
	var buf bytes.Buffer
	if err := document.Execute(&buf, p); err != nil || buf.Len() > 256<<10 {
		safeError(w, 503, "Page unavailable.")
		return false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	n, err := w.Write(buf.Bytes())
	return err == nil && n == buf.Len()
}

const stylesheet = `:root{color-scheme:light dark;font-family:system-ui,sans-serif}body{margin:0;line-height:1.5}header{display:flex;gap:2rem;flex-wrap:wrap;padding:1rem 2rem;border-bottom:1px solid currentColor}main{max-width:56rem;margin:2rem auto;padding:0 1.5rem}h1{font-size:1.6rem}.notice{border-inline-start:4px solid currentColor;padding:.75rem}form{max-width:36rem;margin:1.5rem 0}label,input{display:block}input{box-sizing:border-box;width:100%;padding:.6rem;margin:.25rem 0 1rem}button{padding:.65rem 1rem;cursor:pointer}dt{font-weight:bold}dd{margin:0 0 1rem;overflow-wrap:anywhere}.description{white-space:pre-wrap}.row-lookup{margin:0;min-width:10rem}.table-scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:start;vertical-align:top;border-bottom:1px solid currentColor;padding:.5rem;overflow-wrap:anywhere}caption{text-align:start;font-weight:bold}:focus-visible{outline:3px solid Highlight;outline-offset:3px}`
