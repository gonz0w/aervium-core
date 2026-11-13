// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

// Every keyset is over a fixed reviewed key. Raw policy rows are one per
// response, not a large cached snapshot. Context exclusion is independently
// checked over all seventeen relations before and after the complete scan.
const contextPredicate = "environment_id=$1 AND account_id=$2"

var qForeign = foreignQuery()

func foreignQuery() querySpec {
	tables := []string{"aervium_bookkeeping.account_anchor", "aervium_bookkeeping.wrapping_key_lifetime", "aervium_bookkeeping.encryption_attempt", "aervium_bookkeeping.decision_watermark", "aervium_identity.object_lifetime", "aervium_identity.account_state", "aervium_identity.live_principal", "aervium_identity.inline_policy", "aervium_identity.trust_binding", "aervium_identity.live_credential", "aervium_identity.credential_secret", "aervium_audit.audit_event", "aervium_audit.export_state", "aervium_endpoint.record_lifetime", "aervium_endpoint.certificate", "aervium_endpoint.live_secret", "aervium_endpoint.active_state"}
	q := querySpec{sql: "SELECT ", max: 1}
	for i, table := range tables {
		if i > 0 {
			q.sql += ","
		}
		name := "foreign_" + table[len("aervium_"):]
		for j := range name {
			if name[j] == '.' {
				name = name[:j] + "_" + name[j+1:]
			}
		}
		q.sql += "EXISTS(SELECT 1 FROM " + table + " WHERE environment_id IS NULL OR account_id IS NULL OR environment_id<>$1 OR account_id<>$2) AS " + name
		q.columns = append(q.columns, column{name, 16, 1})
	}
	return q
}

var qObjects = querySpec{`SELECT environment_id,account_id,public_id,kind::pg_catalog.int4 AS kind,history_slot,generation,secret_record_id,original_arn FROM aervium_identity.object_lifetime WHERE ` + contextPredicate + ` AND history_slot>$3 ORDER BY history_slot LIMIT 64`, columns(column{"public_id", 25, 21}, column{"kind", 23, 11}, column{"history_slot", 23, 11}, column{"generation", 17, 18}, column{"secret_record_id", 17, 34}, column{"original_arn", 25, 2048}), 64}
var qPrincipals = querySpec{`SELECT environment_id,account_id,public_id,kind::pg_catalog.int4 AS kind,live_slot::pg_catalog.int4 AS live_slot,name,path,created_seconds,created_nanoseconds,description,max_session_seconds,trust_document,trust_size,policy_contract::pg_catalog.int4 AS policy_contract,binding_contract::pg_catalog.int4 AS binding_contract FROM aervium_identity.live_principal WHERE ` + contextPredicate + ` AND (kind,live_slot)>($3,$4) ORDER BY kind,live_slot LIMIT 1`, columns(column{"public_id", 25, 21}, column{"kind", 23, 11}, column{"live_slot", 23, 11}, column{"name", 25, 64}, column{"path", 25, 512}, column{"created_seconds", 20, 20}, column{"created_nanoseconds", 23, 11}, column{"description", 25, 2000}, column{"max_session_seconds", 23, 11}, column{"trust_document", 17, 524290}, column{"trust_size", 23, 11}, column{"policy_contract", 23, 11}, column{"binding_contract", 23, 11}), 1}
var qPolicies = querySpec{`SELECT environment_id,account_id,owner_id,owner_kind::pg_catalog.int4 AS owner_kind,policy_name,policy_slot::pg_catalog.int4 AS policy_slot,document,semantic_size,policy_contract::pg_catalog.int4 AS policy_contract FROM aervium_identity.inline_policy WHERE ` + contextPredicate + ` AND (owner_kind,owner_id COLLATE "C",policy_name COLLATE "C")>($3,$4,$5) ORDER BY owner_kind,owner_id COLLATE "C",policy_name COLLATE "C" LIMIT 1`, columns(column{"owner_id", 25, 21}, column{"owner_kind", 23, 11}, column{"policy_name", 25, 128}, column{"policy_slot", 23, 11}, column{"document", 17, 524290}, column{"semantic_size", 23, 11}, column{"policy_contract", 23, 11}), 1}
var qBindings = querySpec{`SELECT environment_id,account_id,role_id,role_kind::pg_catalog.int4 AS role_kind,statement_ordinal::pg_catalog.int4 AS statement_ordinal,principal_ordinal::pg_catalog.int4 AS principal_ordinal,binding_slot::pg_catalog.int4 AS binding_slot,source_arn,is_root,user_id,user_kind::pg_catalog.int4 AS user_kind FROM aervium_identity.trust_binding WHERE ` + contextPredicate + ` AND role_id=$3 AND binding_slot>$4 ORDER BY binding_slot LIMIT 64`, columns(column{"role_id", 25, 21}, column{"role_kind", 23, 11}, column{"statement_ordinal", 23, 11}, column{"principal_ordinal", 23, 11}, column{"binding_slot", 23, 11}, column{"source_arn", 25, 2048}, column{"is_root", 16, 1}, column{"user_id", 25, 21}, column{"user_kind", 23, 11}), 64}
var qBindingCount = querySpec{`SELECT pg_catalog.count(*)::pg_catalog.int8 AS count FROM aervium_identity.trust_binding`, []column{{"count", 20, 20}}, 1}
var qCredentials = querySpec{`SELECT environment_id,account_id,public_id,kind::pg_catalog.int4 AS kind,owner_id,owner_kind::pg_catalog.int4 AS owner_kind,live_slot::pg_catalog.int4 AS live_slot,status,session_name,token_hash,issued_seconds,issued_nanoseconds,expires_seconds,expires_nanoseconds FROM aervium_identity.live_credential WHERE ` + contextPredicate + ` AND (kind,public_id COLLATE "C")>($3,$4) ORDER BY kind,public_id COLLATE "C" LIMIT 64`, columns(column{"public_id", 25, 20}, column{"kind", 23, 11}, column{"owner_id", 25, 21}, column{"owner_kind", 23, 11}, column{"live_slot", 23, 11}, column{"status", 25, 8}, column{"session_name", 25, 64}, column{"token_hash", 17, 66}, column{"issued_seconds", 20, 20}, column{"issued_nanoseconds", 23, 11}, column{"expires_seconds", 20, 20}, column{"expires_nanoseconds", 23, 11}), 64}
var qSecrets = querySpec{`SELECT environment_id,account_id,public_id,kind::pg_catalog.int4 AS kind,secret_record_id,purpose::pg_catalog.int4 AS purpose,wrapping_key_id,envelope_contract::pg_catalog.int4 AS envelope_contract,payload_contract::pg_catalog.int4 AS payload_contract,envelope FROM aervium_identity.credential_secret WHERE ` + contextPredicate + ` AND public_id COLLATE "C">$3 ORDER BY public_id COLLATE "C" LIMIT 64`, columns(column{"public_id", 25, 20}, column{"kind", 23, 11}, column{"secret_record_id", 17, 34}, column{"purpose", 23, 11}, column{"wrapping_key_id", 17, 34}, column{"envelope_contract", 23, 11}, column{"payload_contract", 23, 11}, column{"envelope", 17, 214}), 64}
var qEndpointLifetimes = querySpec{`SELECT environment_id,account_id,secret_record_id,purpose::pg_catalog.int4 AS purpose,history_slot::pg_catalog.int4 AS history_slot FROM aervium_endpoint.record_lifetime WHERE ` + contextPredicate + ` AND history_slot>$3 ORDER BY history_slot LIMIT 64`, columns(column{"secret_record_id", 17, 34}, column{"purpose", 23, 11}, column{"history_slot", 23, 11}), 64}
var qCertificates = querySpec{`SELECT environment_id,account_id,secret_record_id,purpose::pg_catalog.int4 AS purpose,issuer_record_id,issuer_purpose::pg_catalog.int4 AS issuer_purpose,certificate_contract::pg_catalog.int4 AS certificate_contract,der,der_sha256,serial,issued_seconds,issued_nanoseconds,not_before_seconds,not_after_seconds FROM aervium_endpoint.certificate WHERE ` + contextPredicate + ` AND purpose=$3 AND secret_record_id>$4 ORDER BY secret_record_id LIMIT 8`, columns(column{"secret_record_id", 17, 34}, column{"purpose", 23, 11}, column{"issuer_record_id", 17, 34}, column{"issuer_purpose", 23, 11}, column{"certificate_contract", 23, 11}, column{"der", 17, 16386}, column{"der_sha256", 17, 66}, column{"serial", 17, 34}, column{"issued_seconds", 20, 20}, column{"issued_nanoseconds", 23, 11}, column{"not_before_seconds", 20, 20}, column{"not_after_seconds", 20, 20}), 8}
var qIssuerCertificate = querySpec{`SELECT der FROM aervium_endpoint.certificate WHERE ` + contextPredicate + ` AND secret_record_id=$3 AND purpose=3 LIMIT 2`, []column{{"der", 17, 16386}}, 2}
var qEndpointSecrets = querySpec{`SELECT environment_id,account_id,secret_record_id,purpose::pg_catalog.int4 AS purpose,live_slot::pg_catalog.int4 AS live_slot,wrapping_key_id,envelope_contract::pg_catalog.int4 AS envelope_contract,payload_contract::pg_catalog.int4 AS payload_contract,envelope FROM aervium_endpoint.live_secret WHERE ` + contextPredicate + ` AND secret_record_id>$3 ORDER BY secret_record_id LIMIT 8`, columns(column{"secret_record_id", 17, 34}, column{"purpose", 23, 11}, column{"live_slot", 23, 11}, column{"wrapping_key_id", 17, 34}, column{"envelope_contract", 23, 11}, column{"payload_contract", 23, 11}, column{"envelope", 17, 8346}), 8}
var qEndpointActive = querySpec{`SELECT environment_id,account_id,certificate_contract::pg_catalog.int4 AS certificate_contract,cursor_contract::pg_catalog.int4 AS cursor_contract,ca_record_id,ca_purpose::pg_catalog.int4 AS ca_purpose,leaf_record_id,leaf_purpose::pg_catalog.int4 AS leaf_purpose,cursor_record_id,cursor_purpose::pg_catalog.int4 AS cursor_purpose FROM aervium_endpoint.active_state LIMIT 2`, columns(column{"certificate_contract", 23, 11}, column{"cursor_contract", 23, 11}, column{"ca_record_id", 17, 34}, column{"ca_purpose", 23, 11}, column{"leaf_record_id", 17, 34}, column{"leaf_purpose", 23, 11}, column{"cursor_record_id", 17, 34}, column{"cursor_purpose", 23, 11}), 2}
var qAuditState = querySpec{`SELECT environment_id,account_id,record_contract::pg_catalog.int4 AS record_contract,last_sequence,exported_through,pending_records,pending_bytes FROM aervium_audit.export_state LIMIT 2`, columns(column{"record_contract", 23, 11}, column{"last_sequence", 17, 18}, column{"exported_through", 17, 18}, column{"pending_records", 23, 11}, column{"pending_bytes", 20, 20}), 2}
var qAuditEvents = querySpec{`SELECT environment_id,account_id,sequence,event_id,record_contract::pg_catalog.int4 AS record_contract,canonical_record,record_bytes FROM aervium_audit.audit_event WHERE ` + contextPredicate + ` AND sequence>$3 ORDER BY sequence LIMIT 32`, columns(column{"sequence", 17, 18}, column{"event_id", 17, 34}, column{"record_contract", 23, 11}, column{"canonical_record", 17, 4098}, column{"record_bytes", 23, 11}), 32}
var qAuditIDs = querySpec{`SELECT environment_id,account_id,event_id FROM aervium_audit.audit_event WHERE ` + contextPredicate + ` AND event_id>$3 ORDER BY event_id LIMIT 64`, columns(column{"event_id", 17, 34}), 64}

// Completeness counts expose rows outside a keyset's admitted range; no malformed
// negative/zero kind, slot or purpose may silently disappear behind paging.
var qCounts = countQuery()

func countQuery() querySpec {
	tables := []string{"aervium_bookkeeping.account_anchor", "aervium_bookkeeping.wrapping_key_lifetime", "aervium_bookkeeping.encryption_attempt", "aervium_bookkeeping.decision_watermark", "aervium_identity.object_lifetime", "aervium_identity.account_state", "aervium_identity.live_principal", "aervium_identity.inline_policy", "aervium_identity.trust_binding", "aervium_identity.live_credential", "aervium_identity.credential_secret", "aervium_audit.audit_event", "aervium_audit.export_state", "aervium_endpoint.record_lifetime", "aervium_endpoint.certificate", "aervium_endpoint.live_secret", "aervium_endpoint.active_state"}
	q := querySpec{sql: "SELECT ", max: 1}
	for i, table := range tables {
		if i > 0 {
			q.sql += ","
		}
		name := "count_" + table[len("aervium_"):]
		for j := range name {
			if name[j] == '.' {
				name = name[:j] + "_" + name[j+1:]
			}
		}
		q.sql += "(SELECT pg_catalog.count(*) FROM " + table + ") AS " + name
		q.columns = append(q.columns, column{name, 20, 20})
	}
	return q
}
