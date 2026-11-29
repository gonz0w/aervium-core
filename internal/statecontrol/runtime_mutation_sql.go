// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

const mutationUserSQL = `INSERT INTO aervium_identity.live_principal (environment_id,account_id,public_id,kind,live_slot,name,path,created_seconds,created_nanoseconds) VALUES ($1,$2,$3,1,$4,$5,$6,$7,$8)`
const mutationRoleSQL = `INSERT INTO aervium_identity.live_principal (environment_id,account_id,public_id,kind,live_slot,name,path,created_seconds,created_nanoseconds,description,max_session_seconds,trust_document,trust_size,policy_contract,binding_contract) VALUES ($1,$2,$3,2,$4,$5,$6,$7,$8,$9,$10,$11,$12,1,1)`
const mutationFloorSQL = `UPDATE aervium_identity.account_state SET allocation_floor=$3 WHERE environment_id=$1 AND account_id=$2 AND allocation_floor=$4`
const mutationDeletePrincipalSQL = `DELETE FROM aervium_identity.live_principal WHERE environment_id=$1 AND account_id=$2 AND public_id=$3 AND kind=$4`
const mutationPolicySQL = `INSERT INTO aervium_identity.inline_policy (environment_id,account_id,owner_id,owner_kind,policy_name,policy_slot,document,semantic_size,policy_contract) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1)`
const mutationUpdatePolicySQL = `UPDATE aervium_identity.inline_policy SET document=$6,semantic_size=$7,policy_contract=1 WHERE environment_id=$1 AND account_id=$2 AND owner_id=$3 AND owner_kind=$4 AND policy_name=$5`
const mutationDeletePolicySQL = `DELETE FROM aervium_identity.inline_policy WHERE environment_id=$1 AND account_id=$2 AND owner_id=$3 AND owner_kind=$4 AND policy_name=$5`
const mutationUpdateTrustSQL = `UPDATE aervium_identity.live_principal SET trust_document=$4,trust_size=$5,policy_contract=1,binding_contract=1 WHERE environment_id=$1 AND account_id=$2 AND public_id=$3 AND kind=2`
const mutationBindingSQL = `INSERT INTO aervium_identity.trust_binding (environment_id,account_id,role_id,role_kind,statement_ordinal,principal_ordinal,binding_slot,source_arn,is_root,user_id,user_kind) VALUES ($1,$2,$3,2,$4,$5,$6,$7,$8,$9,1)`
const mutationIAMKeySQL = `INSERT INTO aervium_identity.live_credential (environment_id,account_id,public_id,kind,owner_id,owner_kind,live_slot,status,issued_seconds,issued_nanoseconds) VALUES ($1,$2,$3,3,$4,1,$5,'Active',$6,$7)`
const mutationSessionSQL = `INSERT INTO aervium_identity.live_credential (environment_id,account_id,public_id,kind,owner_id,owner_kind,live_slot,session_name,token_hash,issued_seconds,issued_nanoseconds,expires_seconds,expires_nanoseconds) VALUES ($1,$2,$3,4,$4,2,$5,$6,$7,$8,$9,$10,$11)`
const mutationCiphertextSQL = `INSERT INTO aervium_identity.credential_secret (environment_id,account_id,public_id,kind,secret_record_id,purpose,wrapping_key_id,envelope_contract,payload_contract,envelope) VALUES ($1,$2,$3,$4,$5,$6,$7,1,1,$8)`
const mutationStatusSQL = `UPDATE aervium_identity.live_credential SET status=$5 WHERE environment_id=$1 AND account_id=$2 AND public_id=$3 AND owner_id=$4 AND kind=3`
const mutationDeleteCiphertextSQL = `DELETE FROM aervium_identity.credential_secret WHERE environment_id=$1 AND account_id=$2 AND public_id=$3 AND kind=3`
const mutationDeleteKeySQL = `DELETE FROM aervium_identity.live_credential WHERE environment_id=$1 AND account_id=$2 AND public_id=$3 AND owner_id=$4 AND kind=3`

var qMutationDeleteBindings = mutationCountQuery(`WITH removed AS (DELETE FROM aervium_identity.trust_binding WHERE environment_id=$1 AND account_id=$2 AND role_id=$3 AND role_kind=2 RETURNING 1) SELECT pg_catalog.count(*) AS removed FROM removed`)
var qMutationDeleteRoleSecrets = mutationCountQuery(`WITH removed AS (DELETE FROM aervium_identity.credential_secret WHERE environment_id=$1 AND account_id=$2 AND kind=4 AND public_id IN (SELECT public_id FROM aervium_identity.live_credential WHERE environment_id=$1 AND account_id=$2 AND owner_id=$3 AND kind=4) RETURNING 1) SELECT pg_catalog.count(*) AS removed FROM removed`)
var qMutationDeleteRoleSessions = mutationCountQuery(`WITH removed AS (DELETE FROM aervium_identity.live_credential WHERE environment_id=$1 AND account_id=$2 AND owner_id=$3 AND kind=4 RETURNING 1) SELECT pg_catalog.count(*) AS removed FROM removed`)
var qMutationSweepSecrets = mutationCountQuery(`WITH removed AS (DELETE FROM aervium_identity.credential_secret WHERE environment_id=$1 AND account_id=$2 AND kind=4 AND public_id IN (SELECT public_id FROM aervium_identity.live_credential WHERE environment_id=$1 AND account_id=$2 AND kind=4 AND (expires_seconds<$3 OR (expires_seconds=$3 AND expires_nanoseconds<=$4))) RETURNING 1) SELECT pg_catalog.count(*) AS removed FROM removed`)
var qMutationSweepSessions = mutationCountQuery(`WITH removed AS (DELETE FROM aervium_identity.live_credential WHERE environment_id=$1 AND account_id=$2 AND kind=4 AND (expires_seconds<$3 OR (expires_seconds=$3 AND expires_nanoseconds<=$4)) RETURNING 1) SELECT pg_catalog.count(*) AS removed FROM removed`)

func mutationCountQuery(sql string) querySpec {
	return querySpec{sql: sql, columns: []column{{"removed", 20, 20}}, max: 1}
}
func mutationProjection(sql string) (Projection, bool) {
	for _, q := range []querySpec{qMutationDeleteBindings, qMutationDeleteRoleSecrets, qMutationDeleteRoleSessions, qMutationSweepSecrets, qMutationSweepSessions} {
		if q.sql == sql {
			return Projection{ID: "runtime-bounded-removal", MaxRows: 1, CommandTag: "SELECT", TxStatuses: "T", Columns: []ProjectionColumn{{Name: "removed", OID: 20, MaxBytes: 20}}}, true
		}
	}
	for _, q := range []string{mutationUserSQL, mutationRoleSQL, mutationPolicySQL, mutationBindingSQL, mutationIAMKeySQL, mutationSessionSQL, mutationCiphertextSQL} {
		if q == sql {
			return Projection{ID: "runtime-insert", CommandTag: "INSERT 0 1", TxStatuses: "T"}, true
		}
	}
	for _, q := range []string{mutationFloorSQL, mutationUpdatePolicySQL, mutationUpdateTrustSQL, mutationStatusSQL} {
		if q == sql {
			return Projection{ID: "runtime-update", CommandTag: "UPDATE 1", TxStatuses: "T"}, true
		}
	}
	for _, q := range []string{mutationDeletePrincipalSQL, mutationDeletePolicySQL, mutationDeleteCiphertextSQL, mutationDeleteKeySQL} {
		if q == sql {
			return Projection{ID: "runtime-delete", CommandTag: "DELETE 1", TxStatuses: "T"}, true
		}
	}
	return Projection{}, false
}
