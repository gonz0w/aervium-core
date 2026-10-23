// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

// Exact ordered column names, builtin types, NOT NULL/primary-key nullability
// and explicit C/implicit default collation copied from the admitted install.psql.
// ! means not-null, ? nullable; - means zero collation. No runtime SQL parsing.
var relationColumnSource = map[string]string{
	"account_anchor":        "singleton:int2!:- environment_id:bytea!:- account_id:bytea!:-",
	"wrapping_key_lifetime": "environment_id:bytea!:- account_id:bytea!:- wrapping_key_id:bytea!:- lifetime_slot:int2!:-",
	"encryption_attempt":    "environment_id:bytea!:- account_id:bytea!:- wrapping_key_id:bytea!:- attempts:int4!:-",
	"decision_watermark":    "environment_id:bytea!:- account_id:bytea!:- utc_seconds:int8!:- nanoseconds:int4!:-",
	"object_lifetime":       "environment_id:bytea!:- account_id:bytea!:- public_id:text!:C kind:int2!:- history_slot:int4!:- generation:bytea!:- secret_record_id:bytea?:- original_arn:text?:C",
	"account_state":         "environment_id:bytea!:- account_id:bytea!:- bootstrap_user_id:text!:C bootstrap_kind:int2!:- active_wrapping_key_id:bytea!:- allocation_floor:bytea!:-",
	"live_principal":        "environment_id:bytea!:- account_id:bytea!:- public_id:text!:C kind:int2!:- live_slot:int2!:- name:text!:C path:text!:C created_seconds:int8!:- created_nanoseconds:int4!:- description:text?:default max_session_seconds:int4?:- trust_document:bytea?:- trust_size:int4?:- policy_contract:int2?:- binding_contract:int2?:-",
	"inline_policy":         "environment_id:bytea!:- account_id:bytea!:- owner_id:text!:C owner_kind:int2!:- policy_name:text!:C policy_slot:int2!:- document:bytea!:- semantic_size:int4!:- policy_contract:int2!:-",
	"trust_binding":         "environment_id:bytea!:- account_id:bytea!:- role_id:text!:C role_kind:int2!:- statement_ordinal:int2!:- principal_ordinal:int2!:- binding_slot:int2!:- source_arn:text!:C is_root:bool!:- user_id:text?:C user_kind:int2!:-",
	"live_credential":       "environment_id:bytea!:- account_id:bytea!:- public_id:text!:C kind:int2!:- owner_id:text!:C owner_kind:int2!:- live_slot:int2!:- status:text?:C session_name:text?:C token_hash:bytea?:- issued_seconds:int8!:- issued_nanoseconds:int4!:- expires_seconds:int8?:- expires_nanoseconds:int4?:-",
	"credential_secret":     "environment_id:bytea!:- account_id:bytea!:- public_id:text!:C kind:int2!:- secret_record_id:bytea!:- purpose:int2!:- wrapping_key_id:bytea!:- envelope_contract:int2!:- payload_contract:int2!:- envelope:bytea!:-",
	"audit_event":           "environment_id:bytea!:- account_id:bytea!:- sequence:bytea!:- event_id:bytea!:- record_contract:int2!:- canonical_record:bytea!:- record_bytes:int4!:-",
	"export_state":          "environment_id:bytea!:- account_id:bytea!:- record_contract:int2!:- last_sequence:bytea!:- exported_through:bytea!:- pending_records:int4!:- pending_bytes:int8!:-",
	"record_lifetime":       "environment_id:bytea!:- account_id:bytea!:- secret_record_id:bytea!:- purpose:int2!:- history_slot:int2!:-",
	"certificate":           "environment_id:bytea!:- account_id:bytea!:- secret_record_id:bytea!:- purpose:int2!:- issuer_record_id:bytea!:- issuer_purpose:int2!:- certificate_contract:int2!:- der:bytea!:- der_sha256:bytea!:- serial:bytea!:- issued_seconds:int8!:- issued_nanoseconds:int4!:- not_before_seconds:int8!:- not_after_seconds:int8!:-",
	"live_secret":           "environment_id:bytea!:- account_id:bytea!:- secret_record_id:bytea!:- purpose:int2!:- live_slot:int2!:- wrapping_key_id:bytea!:- envelope_contract:int2!:- payload_contract:int2!:- envelope:bytea!:-",
	"active_state":          "environment_id:bytea!:- account_id:bytea!:- certificate_contract:int2!:- cursor_contract:int2!:- ca_record_id:bytea!:- ca_purpose:int2!:- leaf_record_id:bytea!:- leaf_purpose:int2!:- cursor_record_id:bytea!:- cursor_purpose:int2!:-",
	"installation":          "singleton:int2!:- schema_contract:int2!:- source_inventory_contract:int2!:- catalog_contract:int2!:- config_contract:int2!:- key_file_contract:int2!:- envelope_contract:int2!:- payload_contract:int2!:- policy_contract:int2!:- binding_contract:int2!:- reservation_contract:int2!:- time_contract:int2!:- audit_contract:int2!:- certificate_contract:int2!:- cursor_contract:int2!:- source_inventory_sha256:bytea!:-",
}
