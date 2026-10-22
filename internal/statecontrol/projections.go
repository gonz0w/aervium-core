// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import "strings"

// Projection is a detached copy of a fixed statement's wire shape. Editing it
// cannot change compiled SQL, execute a statement or establish native authority.
type ProjectionColumn struct {
	Name     string
	OID      uint32
	Format   int16
	MaxBytes int
	Nullable bool
}
type Projection struct {
	ID         string
	Columns    []ProjectionColumn
	MaxRows    int
	CommandTag string
	TxStatuses string
}

func projectionQueries() []struct {
	id string
	q  querySpec
} {
	return []struct {
		id string
		q  querySpec
	}{
		{"session", qSession}, {"manifest", qManifest}, {"empty", qEmpty}, {"registration", qRegistration}, {"advance-time", qAdvance}, {"reserve-attempt", qReserve}, {"anchor", qAnchor}, {"account", qAccount}, {"bootstrap", qBootstrap}, {"history-floor", qHistoryFloor}, {"wrapping-lifetimes", qLifetimes}, {"watermark", qWatermark},
		{"foreign-context", qForeign}, {"relation-counts", qCounts}, {"object-page", qObjects}, {"principal-page", qPrincipals}, {"policy-page", qPolicies}, {"binding-page", qBindings}, {"binding-count", qBindingCount}, {"credential-page", qCredentials}, {"secret-page", qSecrets}, {"endpoint-lifetime-page", qEndpointLifetimes}, {"certificate-page", qCertificates}, {"issuer-certificate", qIssuerCertificate}, {"endpoint-secret-page", qEndpointSecrets}, {"endpoint-active", qEndpointActive}, {"audit-state", qAuditState}, {"audit-page", qAuditEvents}, {"audit-id-page", qAuditIDs},
	}
}

// ProjectionForStatement recognizes only compiled templates or the strict
// bounded SET LOCAL spelling emitted here. It returns no SQL/callback/proof and
// is intended for the fixed worker's pre-decode framer, before sending bytes.
func ProjectionForStatement(sql string) (Projection, bool) {
	if p, ok := ExportProjection(sql); ok {
		return p, true
	}
	if p, ok := runtimeIAMProjection(sql); ok {
		return p, true
	}
	if p, ok := runtimeProjection(sql); ok {
		return p, true
	}
	if p, ok := freshProjection(sql); ok {
		return p, true
	}
	for _, entry := range projectionQueries() {
		if sql == entry.q.sql {
			p := Projection{ID: entry.id, MaxRows: entry.q.max, CommandTag: "SELECT", TxStatuses: "T"}
			if entry.id == "session" {
				p.TxStatuses = "I"
			}
			for i, c := range entry.q.columns {
				p.Columns = append(p.Columns, ProjectionColumn{Name: c.name, OID: c.oid, Format: 0, MaxBytes: c.width, Nullable: columnNullable(entry.q, i)})
			}
			return p, true
		}
	}
	for _, entry := range []struct{ sql, id, tag, status string }{{beginSQL, "begin", "BEGIN", "T"}, {"COMMIT", "commit", "COMMIT", "I"}, {"ROLLBACK", "rollback", "ROLLBACK", "I"}, {insertAnchor, "insert-anchor", "INSERT 0 1", "T"}, {insertWatermark, "insert-watermark", "INSERT 0 1", "T"}, {insertLifetime, "insert-lifetime", "INSERT 0 1", "T"}, {insertAttempt, "insert-attempt", "INSERT 0 1", "T"}} {
		if sql == entry.sql {
			return Projection{ID: entry.id, CommandTag: entry.tag, TxStatuses: entry.status}, true
		}
	}
	for _, name := range []string{"statement_timeout", "lock_timeout"} {
		prefix := "SET LOCAL " + name + " = '"
		if strings.HasPrefix(sql, prefix) && strings.HasSuffix(sql, "ms'") {
			raw := sql[len(prefix) : len(sql)-3]
			n, ok := decimal([]byte(raw), 5000)
			if ok && n > 0 {
				return Projection{ID: "set-" + name, CommandTag: "SET", TxStatuses: "T"}, true
			}
		}
	}
	return Projection{}, false
}

func columnNullable(q querySpec, index int) bool {
	switch q.sql {
	case qObjects.sql:
		return index == 6 || index == 7
	case qPrincipals.sql:
		return index >= 9
	case qBindings.sql:
		return index == 9
	case qCredentials.sql:
		return index == 7 || index == 8 || index == 9 || index == 12 || index == 13
	}
	return false
}
