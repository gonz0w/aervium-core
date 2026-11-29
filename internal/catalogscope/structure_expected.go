// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

// Literal ordered keys and CHECK counts from the admitted install.psql.
// Constraint names and server deparse bytes are deliberately not guessed.
type structureExpectedConstraint struct{ kind, columns, referenced, foreign string }

var structureExpectedKeys = map[string][]structureExpectedConstraint{
	"account_anchor": {
		{"p", "singleton", "", ""},
		{"u", "environment_id,account_id", "", ""},
	},
	"wrapping_key_lifetime": {
		{"p", "environment_id,account_id,wrapping_key_id", "", ""},
		{"u", "environment_id,account_id,lifetime_slot", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
	},
	"encryption_attempt": {
		{"p", "environment_id,account_id,wrapping_key_id", "", ""},
		{"f", "environment_id,account_id,wrapping_key_id", "aervium_bookkeeping.wrapping_key_lifetime", "environment_id,account_id,wrapping_key_id"},
	},
	"decision_watermark": {
		{"p", "environment_id,account_id", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
	},
	"object_lifetime": {
		{"p", "environment_id,account_id,public_id", "", ""},
		{"u", "environment_id,account_id,public_id,kind", "", ""},
		{"u", "environment_id,account_id,public_id,kind,original_arn", "", ""},
		{"u", "environment_id,account_id,public_id,kind,secret_record_id", "", ""},
		{"u", "environment_id,account_id,secret_record_id", "", ""},
		{"u", "environment_id,account_id,generation", "", ""},
		{"u", "environment_id,account_id,history_slot", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
	},
	"account_state": {
		{"p", "environment_id,account_id", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
		{"f", "environment_id,account_id,bootstrap_user_id,bootstrap_kind", "aervium_identity.object_lifetime", "environment_id,account_id,public_id,kind"},
		{"f", "environment_id,account_id,active_wrapping_key_id", "aervium_bookkeeping.wrapping_key_lifetime", "environment_id,account_id,wrapping_key_id"},
	},
	"live_principal": {
		{"p", "environment_id,account_id,public_id", "", ""},
		{"u", "environment_id,account_id,public_id,kind", "", ""},
		{"u", "environment_id,account_id,kind,live_slot", "", ""},
		{"f", "environment_id,account_id,public_id,kind", "aervium_identity.object_lifetime", "environment_id,account_id,public_id,kind"},
	},
	"inline_policy": {
		{"p", "environment_id,account_id,owner_id,policy_name", "", ""},
		{"u", "environment_id,account_id,owner_id,policy_slot", "", ""},
		{"f", "environment_id,account_id,owner_id,owner_kind", "aervium_identity.live_principal", "environment_id,account_id,public_id,kind"},
	},
	"trust_binding": {
		{"p", "environment_id,account_id,role_id,statement_ordinal,principal_ordinal", "", ""},
		{"u", "environment_id,account_id,role_id,binding_slot", "", ""},
		{"f", "environment_id,account_id,role_id,role_kind", "aervium_identity.live_principal", "environment_id,account_id,public_id,kind"},
		{"f", "environment_id,account_id,user_id,user_kind,source_arn", "aervium_identity.object_lifetime", "environment_id,account_id,public_id,kind,original_arn"},
	},
	"live_credential": {
		{"p", "environment_id,account_id,public_id", "", ""},
		{"u", "environment_id,account_id,public_id,kind", "", ""},
		{"u", "environment_id,account_id,owner_id,kind,live_slot", "", ""},
		{"f", "environment_id,account_id,public_id,kind", "aervium_identity.object_lifetime", "environment_id,account_id,public_id,kind"},
		{"f", "environment_id,account_id,owner_id,owner_kind", "aervium_identity.live_principal", "environment_id,account_id,public_id,kind"},
	},
	"credential_secret": {
		{"p", "environment_id,account_id,public_id", "", ""},
		{"f", "environment_id,account_id,public_id,kind", "aervium_identity.live_credential", "environment_id,account_id,public_id,kind"},
		{"f", "environment_id,account_id,public_id,kind,secret_record_id", "aervium_identity.object_lifetime", "environment_id,account_id,public_id,kind,secret_record_id"},
		{"f", "environment_id,account_id,wrapping_key_id", "aervium_bookkeeping.wrapping_key_lifetime", "environment_id,account_id,wrapping_key_id"},
	},
	"audit_event": {
		{"p", "environment_id,account_id,sequence", "", ""},
		{"u", "environment_id,account_id,event_id", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
	},
	"export_state": {
		{"p", "environment_id,account_id", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
	},
	"record_lifetime": {
		{"p", "environment_id,account_id,secret_record_id", "", ""},
		{"u", "environment_id,account_id,secret_record_id,purpose", "", ""},
		{"u", "environment_id,account_id,history_slot", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
	},
	"certificate": {
		{"p", "environment_id,account_id,secret_record_id", "", ""},
		{"u", "environment_id,account_id,secret_record_id,purpose", "", ""},
		{"u", "environment_id,account_id,secret_record_id,purpose,issuer_record_id", "", ""},
		{"u", "environment_id,account_id,issuer_record_id,serial", "", ""},
		{"u", "environment_id,account_id,der_sha256", "", ""},
		{"f", "environment_id,account_id,secret_record_id,purpose", "aervium_endpoint.record_lifetime", "environment_id,account_id,secret_record_id,purpose"},
		{"f", "environment_id,account_id,issuer_record_id,issuer_purpose", "aervium_endpoint.certificate", "environment_id,account_id,secret_record_id,purpose"},
	},
	"live_secret": {
		{"p", "environment_id,account_id,secret_record_id", "", ""},
		{"u", "environment_id,account_id,secret_record_id,purpose", "", ""},
		{"u", "environment_id,account_id,purpose,live_slot", "", ""},
		{"f", "environment_id,account_id,secret_record_id,purpose", "aervium_endpoint.record_lifetime", "environment_id,account_id,secret_record_id,purpose"},
		{"f", "environment_id,account_id,wrapping_key_id", "aervium_bookkeeping.wrapping_key_lifetime", "environment_id,account_id,wrapping_key_id"},
	},
	"active_state": {
		{"p", "environment_id,account_id", "", ""},
		{"f", "environment_id,account_id", "aervium_bookkeeping.account_anchor", "environment_id,account_id"},
		{"f", "environment_id,account_id,ca_record_id,ca_purpose", "aervium_endpoint.live_secret", "environment_id,account_id,secret_record_id,purpose"},
		{"f", "environment_id,account_id,leaf_record_id,leaf_purpose", "aervium_endpoint.live_secret", "environment_id,account_id,secret_record_id,purpose"},
		{"f", "environment_id,account_id,cursor_record_id,cursor_purpose", "aervium_endpoint.live_secret", "environment_id,account_id,secret_record_id,purpose"},
		{"f", "environment_id,account_id,ca_record_id,ca_purpose", "aervium_endpoint.certificate", "environment_id,account_id,secret_record_id,purpose"},
		{"f", "environment_id,account_id,leaf_record_id,leaf_purpose,ca_record_id", "aervium_endpoint.certificate", "environment_id,account_id,secret_record_id,purpose,issuer_record_id"},
	},
	"installation": {
		{"p", "singleton", "", ""},
	},
}

var structureExpectedChecks = map[string]int{
	"account_anchor":        3,
	"wrapping_key_lifetime": 2,
	"encryption_attempt":    1,
	"decision_watermark":    2,
	"object_lifetime":       5,
	"account_state":         2,
	"live_principal":        8,
	"inline_policy":         7,
	"trust_binding":         7,
	"live_credential":       4,
	"credential_secret":     5,
	"audit_event":           5,
	"export_state":          6,
	"record_lifetime":       3,
	"certificate":           12,
	"live_secret":           5,
	"active_state":          5,
	"installation":          16,
}
