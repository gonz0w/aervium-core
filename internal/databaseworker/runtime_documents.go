// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"io"
	"unicode/utf8"
)

// The raw UTF8 document bytes are sent once without JSON/base64 expansion or a
// startup-state cache. A batch uses one original guard exchange, not 100 RPCs.
func WritePublicDocuments(w io.Writer, docs []statecontrol.PublicDocument) error {
	if w == nil || len(docs) < 1 || len(docs) > 100 {
		return ErrAdmission
	}
	queries := make([]statecontrol.DocumentQuery, len(docs))
	total := 0
	for i, d := range docs {
		queries[i] = d.Query
		if len(d.Raw) < 1 || len(d.Raw) > statecontrol.MaxPublicDocumentBytes || !utf8.ValidString(d.Raw) || total > statecontrol.MaxPublicDocumentsBytes-len(d.Raw) {
			return ErrAdmission
		}
		total += len(d.Raw)
	}
	if !statecontrol.ValidDocumentQueries(queries) {
		return ErrAdmission
	}
	var head [7]byte
	copy(head[:5], []byte{'A', 'E', 'D', 'O', 1})
	count := len(docs)
	if count < 1 || count > 100 {
		return ErrAdmission
	}
	binary.BigEndian.PutUint16(head[5:], uint16(count))
	if writeTransactionBytes(w, head[:]) != nil {
		return ErrAdmission
	}
	for _, d := range docs {
		q, e := json.Marshal(d.Query)
		n := len(d.Raw)
		querySize := len(q)
		if e != nil || querySize < 1 || querySize > 512 || n < 1 || n > 262144 {
			return ErrAdmission
		}
		var h [6]byte
		binary.BigEndian.PutUint16(h[:2], uint16(querySize))
		binary.BigEndian.PutUint32(h[2:], uint32(n))
		if writeTransactionBytes(w, h[:]) != nil || writeTransactionBytes(w, q) != nil {
			return ErrAdmission
		}
		for at := 0; at < len(d.Raw); {
			end := at + 16384
			if end > len(d.Raw) {
				end = len(d.Raw)
			}
			if writeTransactionBytes(w, []byte(d.Raw[at:end])) != nil {
				return ErrAdmission
			}
			at = end
		}
	}
	return nil
}
func ReadPublicDocuments(r io.Reader) ([]statecontrol.PublicDocument, error) {
	var head [7]byte
	if r == nil {
		return nil, ErrAdmission
	}
	if _, e := io.ReadFull(r, head[:]); e != nil || !bytes.Equal(head[:5], []byte{'A', 'E', 'D', 'O', 1}) {
		return nil, ErrAdmission
	}
	count := binary.BigEndian.Uint16(head[5:])
	if count < 1 || count > 100 {
		return nil, ErrAdmission
	}
	docs := make([]statecontrol.PublicDocument, 0, int(count))
	queries := make([]statecontrol.DocumentQuery, 0, int(count))
	total := 0
	for i := 0; i < int(count); i++ {
		var h [6]byte
		if _, e := io.ReadFull(r, h[:]); e != nil {
			return nil, ErrAdmission
		}
		size, n := binary.BigEndian.Uint16(h[:2]), binary.BigEndian.Uint32(h[2:])
		if size < 1 || size > 512 || n < 1 || n > 262144 || uint64(total)+uint64(n) > statecontrol.MaxPublicDocumentsBytes {
			return nil, ErrAdmission
		}
		q := make([]byte, int(size))
		if _, e := io.ReadFull(r, q); e != nil {
			return nil, ErrAdmission
		}
		var query statecontrol.DocumentQuery
		d := json.NewDecoder(bytes.NewReader(q))
		d.DisallowUnknownFields()
		if d.Decode(&query) != nil {
			return nil, ErrAdmission
		}
		canonical, e := json.Marshal(query)
		if e != nil || !bytes.Equal(q, canonical) {
			return nil, ErrAdmission
		}
		raw := make([]byte, int(n))
		if _, e := io.ReadFull(r, raw); e != nil || !utf8.Valid(raw) {
			return nil, ErrAdmission
		}
		total += len(raw)
		queries = append(queries, query)
		docs = append(docs, statecontrol.PublicDocument{Query: query, Raw: string(raw)})
	}
	if !statecontrol.ValidDocumentQueries(queries) {
		return nil, ErrAdmission
	}
	return docs, nil
}
