// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

// Fixed first-account statements only. No caller controls a relation, role,
// bootstrap name, policy document, slot, SQL or contract marker.
const freshObjectSQL = `INSERT INTO aervium_identity.object_lifetime (environment_id,account_id,public_id,kind,history_slot,generation,secret_record_id,original_arn) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`
const freshUserSQL = `INSERT INTO aervium_identity.live_principal (environment_id,account_id,public_id,kind,live_slot,name,path,created_seconds,created_nanoseconds) VALUES ($1,$2,$3,1,1,'bootstrap','/',$4,$5)`
const freshPolicySQL = `INSERT INTO aervium_identity.inline_policy (environment_id,account_id,owner_id,owner_kind,policy_name,policy_slot,document,semantic_size,policy_contract) VALUES ($1,$2,$3,1,'bootstrap-admin',1,$4,$5,1)`
const freshAccessMetadataSQL = `INSERT INTO aervium_identity.live_credential (environment_id,account_id,public_id,kind,owner_id,owner_kind,live_slot,status,issued_seconds,issued_nanoseconds) VALUES ($1,$2,$3,3,$4,1,1,'Active',$5,$6)`
const freshSigningSQL = `INSERT INTO aervium_identity.credential_secret (environment_id,account_id,public_id,kind,secret_record_id,purpose,wrapping_key_id,envelope_contract,payload_contract,envelope) VALUES ($1,$2,$3,3,$4,1,$5,1,1,$6)`
const freshEndpointLifetimeSQL = `INSERT INTO aervium_endpoint.record_lifetime (environment_id,account_id,secret_record_id,purpose,history_slot) VALUES ($1,$2,$3,$4,$5)`
const freshCertificateSQL = `INSERT INTO aervium_endpoint.certificate (environment_id,account_id,secret_record_id,purpose,issuer_record_id,issuer_purpose,certificate_contract,der,der_sha256,serial,issued_seconds,issued_nanoseconds,not_before_seconds,not_after_seconds) VALUES ($1,$2,$3,$4,$5,3,1,$6,$7,$8,$9,$10,$11,$12)`
const freshEndpointEnvelopeSQL = `INSERT INTO aervium_endpoint.live_secret (environment_id,account_id,secret_record_id,purpose,live_slot,wrapping_key_id,envelope_contract,payload_contract,envelope) VALUES ($1,$2,$3,$4,1,$5,1,1,$6)`
const freshActiveSQL = `INSERT INTO aervium_endpoint.active_state (environment_id,account_id,certificate_contract,cursor_contract,ca_record_id,ca_purpose,leaf_record_id,leaf_purpose,cursor_record_id,cursor_purpose) VALUES ($1,$2,1,1,$3,3,$4,4,$5,5)`
const freshAccountSQL = `INSERT INTO aervium_identity.account_state (environment_id,account_id,bootstrap_user_id,bootstrap_kind,active_wrapping_key_id,allocation_floor) VALUES ($1,$2,$3,1,$4,$5)`
const freshAuditSQL = `INSERT INTO aervium_audit.audit_event (environment_id,account_id,sequence,event_id,record_contract,canonical_record,record_bytes) VALUES ($1,$2,$3,$4,1,$5,$6)`
const freshExportSQL = `INSERT INTO aervium_audit.export_state (environment_id,account_id,record_contract,last_sequence,exported_through,pending_records,pending_bytes) VALUES ($1,$2,1,$3,$4,2,$5)`

// Same explicit supported M1 bootstrap action set, no future/wildcard expansion.
const freshBootstrapPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:CreateRole","iam:CreateUser","iam:DeleteAccessKey","iam:DeleteRole","iam:DeleteRolePolicy","iam:DeleteUser","iam:DeleteUserPolicy","iam:GetRole","iam:GetRolePolicy","iam:GetUser","iam:GetUserPolicy","iam:ListAccessKeys","iam:ListRolePolicies","iam:ListRoles","iam:ListUserPolicies","iam:ListUsers","iam:PutRolePolicy","iam:PutUserPolicy","iam:UpdateAccessKey","iam:UpdateAssumeRolePolicy","sts:AssumeRole"],"Resource":"*"}]}`

func freshSQLInventory() []string {
	return []string{freshObjectSQL, freshUserSQL, freshPolicySQL, freshAccessMetadataSQL, freshSigningSQL, freshEndpointLifetimeSQL, freshCertificateSQL, freshEndpointEnvelopeSQL, freshActiveSQL, freshAccountSQL, freshAuditSQL, freshExportSQL}
}
func freshProjection(sql string) (Projection, bool) {
	for _, fixed := range freshSQLInventory() {
		if sql == fixed {
			return Projection{ID: "fresh-insert", CommandTag: "INSERT 0 1", TxStatuses: "T"}, true
		}
	}
	return Projection{}, false
}
