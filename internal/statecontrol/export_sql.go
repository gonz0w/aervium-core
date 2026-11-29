// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

var qExportRows = querySpec{`SELECT environment_id,account_id,sequence,event_id,record_contract::pg_catalog.int4 AS record_contract,canonical_record,record_bytes FROM aervium_audit.audit_event WHERE environment_id=$1 AND account_id=$2 AND sequence>$3 AND sequence<=$4 ORDER BY sequence LIMIT 64`, columns(column{"sequence", 17, 18}, column{"event_id", 17, 34}, column{"record_contract", 23, 11}, column{"canonical_record", 17, 4098}, column{"record_bytes", 23, 11}), 64}
var qExportPending = querySpec{`SELECT pg_catalog.count(*)::pg_catalog.int8 AS pending_records,COALESCE(pg_catalog.sum(record_bytes),0)::pg_catalog.int8 AS pending_bytes,COALESCE((SELECT sequence FROM aervium_audit.audit_event WHERE environment_id=$1 AND account_id=$2 AND sequence>$3 ORDER BY sequence LIMIT 1),pg_catalog.decode(pg_catalog.repeat('00',8),'hex')) AS minimum,COALESCE((SELECT sequence FROM aervium_audit.audit_event WHERE environment_id=$1 AND account_id=$2 AND sequence>$3 ORDER BY sequence DESC LIMIT 1),pg_catalog.decode(pg_catalog.repeat('00',8),'hex')) AS maximum FROM aervium_audit.audit_event WHERE environment_id=$1 AND account_id=$2 AND sequence>$3`, []column{{"pending_records", 20, 20}, {"pending_bytes", 20, 20}, {"minimum", 17, 18}, {"maximum", 17, 18}}, 1}

const exportCheckpointSQL = `UPDATE aervium_audit.export_state SET exported_through=$3,pending_records=$4,pending_bytes=$5 WHERE environment_id=$1 AND account_id=$2 AND record_contract=1 AND exported_through=$6 AND last_sequence=$7 AND pending_records=$8 AND pending_bytes=$9`

// ExportProjection returns only detached fixed wire metadata, never SQL or
// file/commit authority. The fixed worker uses it before sending each template.
func ExportProjection(sql string) (Projection, bool) {
	if sql == exportCheckpointSQL {
		return Projection{ID: "export-checkpoint", CommandTag: "UPDATE 1", TxStatuses: "T"}, true
	}
	for _, entry := range []struct {
		id string
		q  querySpec
	}{{"export-prefix", qExportRows}, {"export-pending", qExportPending}} {
		if sql == entry.q.sql {
			p := Projection{ID: entry.id, MaxRows: entry.q.max, CommandTag: "SELECT", TxStatuses: "T"}
			for _, c := range entry.q.columns {
				p.Columns = append(p.Columns, ProjectionColumn{Name: c.name, OID: c.oid, MaxBytes: c.width})
			}
			return p, true
		}
	}
	return Projection{}, false
}
