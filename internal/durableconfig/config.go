// SPDX-License-Identifier: BSD-3-Clause
// Package durableconfig implements isolated M2 v1 byte and lexical admission.
// Its results are deployment expectations, never filesystem or DB authority.
package durableconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxBytes = 16384

var (
	ErrConfig      = errors.New("invalid durable configuration")
	ErrEnvironment = errors.New("unsupported database environment")
)

// Values is a detached metadata snapshot. Editing it cannot change a Config or
// manufacture an admitted one. It must not be treated as native custody proof.
type Values struct {
	AccountID string
	Owners    Owners
	Database  Database
	Paths     Paths
	Listen    Listen
}

type Owners struct {
	WriterUID, MigratorUID, PostgresUID, OperatorGID, SocketGID uint32
}

type Database struct {
	Name, SocketDir, DataDir string
	Port                     uint16
}

type Paths struct {
	ControlDir, StateDir, KeyFile, BackupDir, ExportDir, ProfileDir string
}

type Listen struct {
	IAMPort, STSPort uint16
}

// Config retains private validated values. Only Parse/Read can admit it.
type Config struct {
	values Values
	valid  bool
}

func (Config) String() string       { return "[durable configuration redacted]" }
func (c Config) GoString() string   { return c.String() }
func (Values) String() string       { return "[durable configuration values redacted]" }
func (v Values) GoString() string   { return v.String() }
func (Database) String() string     { return "[database configuration redacted]" }
func (d Database) GoString() string { return d.String() }
func (Paths) String() string        { return "[deployment paths redacted]" }
func (p Paths) GoString() string    { return p.String() }

// Values returns a copy for explicit use after the caller's separate native
// admission. A nil or zero Config never yields usable values.
func (c *Config) Values() (Values, error) {
	if c == nil || !c.valid {
		return Values{}, ErrConfig
	}
	return c.values, nil
}

// Read bounds growth to MaxBytes+1 and suppresses reader diagnostics. The caller
// must independently establish descriptor custody; no pathname is opened here.
func Read(r io.Reader) (*Config, error) {
	if r == nil {
		return nil, ErrConfig
	}
	b, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, ErrConfig
	}
	return Parse(b)
}

// Parse admits exactly two object levels without recursive value decoding.
// Every decoded string has an ASCII-only grammar. Consequently JSON's Unicode
// replacement of an unpaired surrogate cannot be admitted as a valid string.
func Parse(b []byte) (*Config, error) {
	c, problem := parse(b)
	if problem != "" {
		return nil, ErrConfig
	}
	return c, nil
}

// Diagnose reports a fixed hint for offline development. It never returns
// supplied values, unknown field names or decoder errors. Parse and Read
// retain their single generic error at the operator boundary.
func Diagnose(b []byte) string {
	_, problem := parse(b)
	return problem
}

func parse(b []byte) (*Config, string) {
	if len(b) < 1 || len(b) > MaxBytes || !utf8.Valid(b) {
		return nil, "expected 1 to 16384 bytes of UTF-8"
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v Values
	fields := map[string]func() bool{
		"format":     func() bool { s, ok := stringToken(d); return ok && s == "aervium-durable-config" },
		"version":    func() bool { n, ok := integer(d, 1, 1); return ok && n == 1 },
		"account_id": func() bool { s, ok := stringToken(d); v.AccountID = s; return ok && digits(s, 12) },
		"owners":     func() bool { return owners(d, &v.Owners) },
		"database":   func() bool { return database(d, &v.Database) },
		"paths":      func() bool { return paths(d, &v.Paths) },
		"listen":     func() bool { return listen(d, &v.Listen) },
	}
	if field, ok := readObject(d, fields); !ok {
		if field != "" {
			return nil, "check the " + field + " field"
		}
		return nil, "check JSON syntax and required, unique v1 fields"
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, "expected one JSON object without trailing data"
	}
	c := &Config{values: v, valid: true}
	if _, err := c.Targets(); err != nil {
		return nil, "separate all eight directory targets, including the key file parent"
	}
	return c, ""
}

func object(d *json.Decoder, fields map[string]func() bool) bool {
	_, ok := readObject(d, fields)
	return ok
}

// Only a recognized field can be named in a diagnostic.
func readObject(d *json.Decoder, fields map[string]func() bool) (string, bool) {
	if !delimiter(d, '{') {
		return "", false
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		name, ok := stringToken(d)
		read, known := fields[name]
		if !ok || !known || seen[name] {
			return "", false
		}
		seen[name] = true
		if !read() {
			return name, false
		}
	}
	return "", len(seen) == len(fields) && delimiter(d, '}')
}

func owners(d *json.Decoder, o *Owners) bool {
	read := func(dst *uint32) func() bool {
		return func() bool { n, ok := integer(d, 1, 2147483647); *dst = n; return ok }
	}
	return object(d, map[string]func() bool{
		"writer_uid": read(&o.WriterUID), "migrator_uid": read(&o.MigratorUID),
		"postgres_uid": read(&o.PostgresUID), "operator_gid": read(&o.OperatorGID),
		"socket_gid": read(&o.SocketGID),
	}) && o.WriterUID != o.MigratorUID && o.WriterUID != o.PostgresUID &&
		o.MigratorUID != o.PostgresUID && o.OperatorGID != o.SocketGID
}

func database(d *json.Decoder, db *Database) bool {
	return object(d, map[string]func() bool{
		"name":       func() bool { s, ok := stringToken(d); db.Name = s; return ok && databaseName(s) },
		"socket_dir": pathField(d, &db.SocketDir, 80),
		"data_dir":   pathField(d, &db.DataDir, 1023),
		"port":       portField(d, &db.Port, 1),
	})
}

func paths(d *json.Decoder, p *Paths) bool {
	return object(d, map[string]func() bool{
		"control_dir": pathField(d, &p.ControlDir, 1023), "state_dir": pathField(d, &p.StateDir, 1023),
		"key_file": pathField(d, &p.KeyFile, 1023), "backup_dir": pathField(d, &p.BackupDir, 1023),
		"export_dir": pathField(d, &p.ExportDir, 1023), "profile_dir": pathField(d, &p.ProfileDir, 1023),
	})
}

func listen(d *json.Decoder, l *Listen) bool {
	return object(d, map[string]func() bool{
		"iam_port": portField(d, &l.IAMPort, 1024), "sts_port": portField(d, &l.STSPort, 1024),
	}) && l.IAMPort != l.STSPort
}

func pathField(d *json.Decoder, dst *string, max int) func() bool {
	return func() bool { s, ok := stringToken(d); *dst = s; return ok && operatorPath(s, max) }
}

func portField(d *json.Decoder, dst *uint16, min uint32) func() bool {
	return func() bool {
		n, ok := integer(d, min, 65535)
		if !ok || n > 65535 {
			return false
		}
		*dst = uint16(n)
		return true
	}
}

func integer(d *json.Decoder, min, max uint32) (uint32, bool) {
	t, err := d.Token()
	s, ok := t.(json.Number)
	if err != nil || !ok || len(s) == 0 {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(string(s), 10, 32)
	if err != nil || n < uint64(min) || n > uint64(max) {
		return 0, false
	}
	return uint32(n), true
}

func delimiter(d *json.Decoder, want json.Delim) bool {
	t, err := d.Token()
	return err == nil && t == want
}

func stringToken(d *json.Decoder) (string, bool) {
	t, err := d.Token()
	s, ok := t.(string)
	return s, err == nil && ok
}

func digits(s string, size int) bool {
	if len(s) != size {
		return false
	}
	for i := range s {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func databaseName(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := range s {
		if !(s[i] >= 'a' && s[i] <= 'z' || s[i] >= '0' && s[i] <= '9' || s[i] == '_') {
			return false
		}
	}
	return true
}

func operatorPath(s string, max int) bool {
	if len(s) < 2 || len(s) > max || s[0] != '/' {
		return false
	}
	for i := range s {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-", rune(c))) {
			return false
		}
	}
	for _, part := range strings.Split(s[1:], "/") {
		if len(part) < 1 || len(part) > 255 || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// CheckEnvironment checks a supplied environment snapshot only; it neither
// reads nor changes process variables. Reject every case-sensitive PG prefix,
// including empty/unknown variables, before future driver construction.
func CheckEnvironment(env []string) error {
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "PG") {
			return ErrEnvironment
		}
	}
	return nil
}
