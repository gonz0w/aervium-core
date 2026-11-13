// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

// Fixed source projections from the admitted bookkeeping, identity and manifest
// contracts. Query identifiers/roles/relations cannot come from configuration or
// callers. These definitions do not qualify installed catalog semantics.
type column struct {
	name  string
	oid   uint32
	width int
}
type querySpec struct {
	sql     string
	columns []column
	max     int
}

const beginSQL = "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"
const insertAnchor = "INSERT INTO aervium_bookkeeping.account_anchor (singleton, environment_id, account_id) VALUES (1,$1,$2)"
const insertWatermark = "INSERT INTO aervium_bookkeeping.decision_watermark (environment_id,account_id,utc_seconds,nanoseconds) VALUES ($1,$2,$3,$4)"
const insertLifetime = "INSERT INTO aervium_bookkeeping.wrapping_key_lifetime (environment_id,account_id,wrapping_key_id,lifetime_slot) VALUES ($1,$2,$3,$4)"
const insertAttempt = "INSERT INTO aervium_bookkeeping.encryption_attempt (environment_id,account_id,wrapping_key_id,attempts) VALUES ($1,$2,$3,0)"

var bindingColumns = []column{{"environment_id", 17, 34}, {"account_id", 17, 26}}

func columns(extra ...column) []column {
	out := append([]column{}, bindingColumns...)
	return append(out, extra...)
}

var qSession = querySpec{
	`SELECT current_user::pg_catalog.text AS current_user, session_user::pg_catalog.text AS session_user, pg_catalog.current_setting('fsync') AS fsync, pg_catalog.current_setting('full_page_writes') AS full_page_writes, pg_catalog.current_setting('synchronous_commit') AS synchronous_commit, NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE pid=pg_catalog.pg_backend_pid() AND locktype='advisory') AS no_advisory_lock, pg_catalog.current_setting('bytea_output') AS bytea_output`,
	[]column{{"current_user", 25, 64}, {"session_user", 25, 64}, {"fsync", 25, 3}, {"full_page_writes", 25, 3}, {"synchronous_commit", 25, 16}, {"no_advisory_lock", 16, 1}, {"bytea_output", 25, 6}}, 1,
}
var qManifest = querySpec{
	`SELECT singleton::pg_catalog.int4 AS singleton,schema_contract::pg_catalog.int4 AS schema_contract,source_inventory_contract::pg_catalog.int4 AS source_inventory_contract,catalog_contract::pg_catalog.int4 AS catalog_contract,config_contract::pg_catalog.int4 AS config_contract,key_file_contract::pg_catalog.int4 AS key_file_contract,envelope_contract::pg_catalog.int4 AS envelope_contract,payload_contract::pg_catalog.int4 AS payload_contract,policy_contract::pg_catalog.int4 AS policy_contract,binding_contract::pg_catalog.int4 AS binding_contract,reservation_contract::pg_catalog.int4 AS reservation_contract,time_contract::pg_catalog.int4 AS time_contract,audit_contract::pg_catalog.int4 AS audit_contract,certificate_contract::pg_catalog.int4 AS certificate_contract,cursor_contract::pg_catalog.int4 AS cursor_contract,source_inventory_sha256 FROM aervium_manifest.installation LIMIT 2`,
	[]column{{"singleton", 23, 11}, {"schema_contract", 23, 11}, {"source_inventory_contract", 23, 11}, {"catalog_contract", 23, 11}, {"config_contract", 23, 11}, {"key_file_contract", 23, 11}, {"envelope_contract", 23, 11}, {"payload_contract", 23, 11}, {"policy_contract", 23, 11}, {"binding_contract", 23, 11}, {"reservation_contract", 23, 11}, {"time_contract", 23, 11}, {"audit_contract", 23, 11}, {"certificate_contract", 23, 11}, {"cursor_contract", 23, 11}, {"source_inventory_sha256", 17, 66}}, 2,
}

// All seventeen application relations except installation are included. An
// existing endpoint/audit/history row is state even when the anchor is absent.
var qEmpty = querySpec{
	`SELECT EXISTS(SELECT 1 FROM aervium_bookkeeping.account_anchor) AS anchor,EXISTS(SELECT 1 FROM aervium_bookkeeping.wrapping_key_lifetime) AS lifetime,EXISTS(SELECT 1 FROM aervium_bookkeeping.encryption_attempt) AS attempt,EXISTS(SELECT 1 FROM aervium_bookkeeping.decision_watermark) AS watermark,EXISTS(SELECT 1 FROM aervium_identity.object_lifetime) AS object_lifetime,EXISTS(SELECT 1 FROM aervium_identity.account_state) AS account_state,EXISTS(SELECT 1 FROM aervium_identity.live_principal) AS live_principal,EXISTS(SELECT 1 FROM aervium_identity.inline_policy) AS inline_policy,EXISTS(SELECT 1 FROM aervium_identity.trust_binding) AS trust_binding,EXISTS(SELECT 1 FROM aervium_identity.live_credential) AS live_credential,EXISTS(SELECT 1 FROM aervium_identity.credential_secret) AS credential_secret,EXISTS(SELECT 1 FROM aervium_audit.audit_event) AS audit_event,EXISTS(SELECT 1 FROM aervium_audit.export_state) AS export_state,EXISTS(SELECT 1 FROM aervium_endpoint.record_lifetime) AS endpoint_lifetime,EXISTS(SELECT 1 FROM aervium_endpoint.certificate) AS certificate,EXISTS(SELECT 1 FROM aervium_endpoint.live_secret) AS live_secret,EXISTS(SELECT 1 FROM aervium_endpoint.active_state) AS active_state`,
	[]column{{"anchor", 16, 1}, {"lifetime", 16, 1}, {"attempt", 16, 1}, {"watermark", 16, 1}, {"object_lifetime", 16, 1}, {"account_state", 16, 1}, {"live_principal", 16, 1}, {"inline_policy", 16, 1}, {"trust_binding", 16, 1}, {"live_credential", 16, 1}, {"credential_secret", 16, 1}, {"audit_event", 16, 1}, {"export_state", 16, 1}, {"endpoint_lifetime", 16, 1}, {"certificate", 16, 1}, {"live_secret", 16, 1}, {"active_state", 16, 1}}, 1,
}
var qRegistration = querySpec{
	`SELECT a.environment_id,a.account_id,k.wrapping_key_id,k.lifetime_slot::pg_catalog.int4 AS lifetime_slot,e.attempts,w.utc_seconds,w.nanoseconds FROM aervium_bookkeeping.account_anchor AS a JOIN aervium_bookkeeping.wrapping_key_lifetime AS k USING(environment_id,account_id) JOIN aervium_bookkeeping.encryption_attempt AS e USING(environment_id,account_id,wrapping_key_id) JOIN aervium_bookkeeping.decision_watermark AS w USING(environment_id,account_id) LIMIT 2`,
	columns(column{"wrapping_key_id", 17, 34}, column{"lifetime_slot", 23, 11}, column{"attempts", 23, 11}, column{"utc_seconds", 20, 20}, column{"nanoseconds", 23, 11}), 2,
}
var qAdvance = querySpec{`SELECT environment_id,account_id,utc_seconds,nanoseconds FROM aervium_bookkeeping.advance_time($1::pg_catalog.bytea,$2::pg_catalog.bytea,$3::pg_catalog.int8,$4::pg_catalog.int4) LIMIT 2`, columns(column{"utc_seconds", 20, 20}, column{"nanoseconds", 23, 11}), 2}
var qReserve = querySpec{`SELECT environment_id,account_id,wrapping_key_id,ordinal FROM aervium_bookkeeping.reserve_attempt($1::pg_catalog.bytea,$2::pg_catalog.bytea,$3::pg_catalog.bytea) LIMIT 2`, columns(column{"wrapping_key_id", 17, 34}, column{"ordinal", 23, 11}), 2}
var qAnchor = querySpec{`SELECT environment_id,account_id,singleton::pg_catalog.int4 AS singleton FROM aervium_bookkeeping.account_anchor LIMIT 2 FOR UPDATE`, columns(column{"singleton", 23, 11}), 2}
var qAccount = querySpec{`SELECT environment_id,account_id,bootstrap_user_id,bootstrap_kind::pg_catalog.int4 AS bootstrap_kind,active_wrapping_key_id,allocation_floor FROM aervium_identity.account_state LIMIT 2`, columns(column{"bootstrap_user_id", 25, 21}, column{"bootstrap_kind", 23, 11}, column{"active_wrapping_key_id", 17, 34}, column{"allocation_floor", 17, 18}), 2}
var qBootstrap = querySpec{`SELECT environment_id,account_id,public_id,kind::pg_catalog.int4 AS kind,generation FROM aervium_identity.object_lifetime WHERE public_id=$1 LIMIT 2`, columns(column{"public_id", 25, 21}, column{"kind", 23, 11}, column{"generation", 17, 18}), 2}

// Bounded server-side metadata aggregate, not full history hydration. It checks
// all contexts and canonical generation widths without loading 65,536 rows.
var qHistoryFloor = querySpec{`SELECT pg_catalog.count(*)::pg_catalog.int8 AS total,pg_catalog.count(*) FILTER (WHERE environment_id=$1 AND account_id=$2)::pg_catalog.int8 AS matched,pg_catalog.bool_and(generation IS NOT NULL AND pg_catalog.octet_length(generation)=8 AND generation<>pg_catalog.decode(pg_catalog.repeat('00',8),'hex')) AS canonical,(SELECT generation FROM aervium_identity.object_lifetime ORDER BY generation DESC LIMIT 1) AS maximum FROM aervium_identity.object_lifetime`, []column{{"total", 20, 20}, {"matched", 20, 20}, {"canonical", 16, 1}, {"maximum", 17, 18}}, 1}
var qLifetimes = querySpec{`SELECT COALESCE(k.environment_id,e.environment_id) AS environment_id,COALESCE(k.account_id,e.account_id) AS account_id,COALESCE(k.wrapping_key_id,e.wrapping_key_id) AS wrapping_key_id,k.lifetime_slot::pg_catalog.int4 AS lifetime_slot,e.attempts FROM aervium_bookkeeping.wrapping_key_lifetime AS k FULL JOIN aervium_bookkeeping.encryption_attempt AS e USING(environment_id,account_id,wrapping_key_id) ORDER BY k.lifetime_slot NULLS LAST LIMIT 4097`, columns(column{"wrapping_key_id", 17, 34}, column{"lifetime_slot", 23, 11}, column{"attempts", 23, 11}), 4097}
var qWatermark = querySpec{`SELECT environment_id,account_id,utc_seconds,nanoseconds FROM aervium_bookkeeping.decision_watermark LIMIT 2`, columns(column{"utc_seconds", 20, 20}, column{"nanoseconds", 23, 11}), 2}
