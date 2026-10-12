// SPDX-License-Identifier: BSD-3-Clause

// Package catalogbytes implements only the catalog contract's ASCII canonical
// JSON byte grammar. It does not validate catalog fields, symbolic keys, hex,
// set ordering, native bounds, source/profile authority or startup admission.
package catalogbytes

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"unicode/utf8"
)

var (
	ErrFormat = errors.New("invalid canonical catalog bytes")
	ErrLimit  = errors.New("catalog byte limit exceeded or invalid")
)

// Limits are trusted caller-supplied byte-layer budgets, not admitted native
// catalog/profile counts. All fields must be positive. Depth counts the root
// value as one; Nodes counts values and object keys. Container bounds each array
// length/object key count. String bounds decoded string/key bytes. Bytes includes
// the terminal LF. The implementation also caps recursive depth at 64.
type Limits struct {
	Bytes, Depth, Nodes, Container, String int
}

func (l Limits) valid() bool {
	return l.Bytes > 0 && l.Depth > 0 && l.Depth <= 64 && l.Nodes > 0 && l.Container > 0 && l.String > 0
}

type budget struct {
	limits Limits
	nodes  int
}

func (b *budget) node(depth int) error {
	if depth > b.limits.Depth || b.nodes >= b.limits.Nodes {
		return ErrLimit
	}
	b.nodes++
	return nil
}

func (b *budget) text(s string) error {
	if len(s) > b.limits.String {
		return ErrLimit
	}
	for i := range len(s) {
		if s[i] > 127 {
			return ErrFormat
		}
	}
	return nil
}

// Encode accepts only nil, bool, int64, ASCII string, []any and map[string]any.
// Typed nil containers and unsupported types reject instead of changing meaning.
// Object keys sort by ASCII bytes; arrays keep their order. The caller must not
// mutate input containers during the call. No input is retained; successful
// output is detached. Errors return no partial bytes or input-bearing details.
func Encode(value any, limits Limits) ([]byte, error) {
	if !limits.valid() {
		return nil, ErrLimit
	}
	e := encoder{budget: budget{limits: limits}}
	if err := e.value(value, 1); err != nil {
		return nil, err
	}
	if err := e.append('\n'); err != nil {
		return nil, err
	}
	return e.out, nil
}

type encoder struct {
	budget
	out []byte
}

func (e *encoder) append(v ...byte) error {
	if len(v) > e.limits.Bytes-len(e.out) {
		return ErrLimit
	}
	e.out = append(e.out, v...)
	return nil
}

func (e *encoder) string(s string) error {
	if err := e.text(s); err != nil {
		return err
	}
	if err := e.append('"'); err != nil {
		return err
	}
	const hex = "0123456789abcdef"
	for i := range len(s) {
		c := s[i]
		var err error
		switch c {
		case '"', '\\':
			err = e.append('\\', c)
		case '\b':
			err = e.append('\\', 'b')
		case '\t':
			err = e.append('\\', 't')
		case '\n':
			err = e.append('\\', 'n')
		case '\f':
			err = e.append('\\', 'f')
		case '\r':
			err = e.append('\\', 'r')
		default:
			if c < 32 {
				err = e.append('\\', 'u', '0', '0', hex[c>>4], hex[c&15])
			} else {
				err = e.append(c)
			}
		}
		if err != nil {
			return err
		}
	}
	return e.append('"')
}

func (e *encoder) value(v any, depth int) error {
	if err := e.node(depth); err != nil {
		return err
	}
	switch v := v.(type) {
	case nil:
		return e.append([]byte("null")...)
	case bool:
		return e.append([]byte(strconv.FormatBool(v))...)
	case int64:
		return e.append([]byte(strconv.FormatInt(v, 10))...)
	case string:
		return e.string(v)
	case []any:
		if v == nil {
			return ErrFormat
		}
		if len(v) > e.limits.Container {
			return ErrLimit
		}
		if err := e.append('['); err != nil {
			return err
		}
		for i, child := range v {
			if i > 0 {
				if err := e.append(','); err != nil {
					return err
				}
			}
			if err := e.value(child, depth+1); err != nil {
				return err
			}
		}
		return e.append(']')
	case map[string]any:
		if v == nil {
			return ErrFormat
		}
		if len(v) > e.limits.Container {
			return ErrLimit
		}
		keys := make([]string, 0, len(v))
		for key := range v {
			if err := e.node(depth + 1); err != nil {
				return err
			}
			if err := e.text(key); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if err := e.append('{'); err != nil {
			return err
		}
		for i, key := range keys {
			if i > 0 {
				if err := e.append(','); err != nil {
					return err
				}
			}
			if err := e.string(key); err != nil {
				return err
			}
			if err := e.append(':'); err != nil {
				return err
			}
			if err := e.value(v[key], depth+1); err != nil {
				return err
			}
		}
		return e.append('}')
	default:
		return ErrFormat
	}
}

// Validate requires exactly the canonical representation, including its one LF.
// It rejects alternate escapes, duplicate keys, nonminimal integers, invalid
// UTF-8, unsupported numbers and trailing data. It performs grammar/budget checks
// only: valid generic JSON (including null) is not a valid catalog baseline.
func Validate(data []byte, limits Limits) error {
	if !limits.valid() || len(data) > limits.Bytes {
		return ErrLimit
	}
	if !utf8.Valid(data) {
		return ErrFormat
	}
	d := decoder{budget: budget{limits: limits}, json: json.NewDecoder(bytes.NewReader(data))}
	d.json.UseNumber()
	v, err := d.value(1)
	if err != nil {
		return err
	}
	if _, err := d.json.Token(); err != io.EOF {
		return ErrFormat
	}
	canonical, err := Encode(v, limits)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, canonical) {
		return ErrFormat
	}
	return nil
}

type decoder struct {
	budget
	json *json.Decoder
}

func (d *decoder) value(depth int) (any, error) {
	if err := d.node(depth); err != nil {
		return nil, err
	}
	token, err := d.json.Token()
	if err != nil {
		return nil, ErrFormat
	}
	switch token := token.(type) {
	case nil, bool:
		return token, nil
	case string:
		if err := d.text(token); err != nil {
			return nil, err
		}
		return token, nil
	case json.Number:
		n, err := strconv.ParseInt(string(token), 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != string(token) {
			return nil, ErrFormat
		}
		return n, nil
	case json.Delim:
		switch token {
		case '[':
			values := []any{}
			for d.json.More() {
				if len(values) >= d.limits.Container {
					return nil, ErrLimit
				}
				child, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				values = append(values, child)
			}
			if end, err := d.json.Token(); err != nil || end != json.Delim(']') {
				return nil, ErrFormat
			}
			return values, nil
		case '{':
			values := map[string]any{}
			for d.json.More() {
				if len(values) >= d.limits.Container {
					return nil, ErrLimit
				}
				if err := d.node(depth + 1); err != nil {
					return nil, err
				}
				key, err := d.json.Token()
				name, ok := key.(string)
				if err != nil || !ok {
					return nil, ErrFormat
				}
				if err := d.text(name); err != nil {
					return nil, err
				}
				if _, exists := values[name]; exists {
					return nil, ErrFormat
				}
				child, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				values[name] = child
			}
			if end, err := d.json.Token(); err != nil || end != json.Delim('}') {
				return nil, ErrFormat
			}
			return values, nil
		}
	}
	return nil, ErrFormat
}

// Digest validates canonical grammar and budgets before hashing the exact bytes,
// including LF. It returns a zero digest on failure. This does not admit the
// provenance, fields or completeness of either an expected or observed catalog.
func Digest(data []byte, limits Limits) ([sha256.Size]byte, error) {
	if err := Validate(data, limits); err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(data), nil
}
