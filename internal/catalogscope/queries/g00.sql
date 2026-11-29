WITH app AS (
 SELECT c.*, n.nspname AS schema_name FROM pg_catalog.pg_class c
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind='r'
), rels AS (
 SELECT a.oid, a.schema_name||'.'||a.relname AS symbol, false AS generated FROM app a
 UNION ALL SELECT t.oid, 'toast:'||a.schema_name||'.'||a.relname, true
 FROM app a JOIN pg_catalog.pg_class t ON t.oid=a.reltoastrelid
), ix AS (
 SELECT i.*, r.symbol AS table_symbol,r.generated,
 CASE WHEN r.generated THEN 'toast-index:'||pg_catalog.substr(r.symbol,7)
 ELSE n.nspname||'.'||c.relname END AS symbol
 FROM pg_catalog.pg_index i JOIN rels r ON r.oid=i.indrelid
 LEFT JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 LEFT JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
), cons AS (
 SELECT c.*, n.nspname||'.'||r.relname AS table_symbol,
 n.nspname||'.'||r.relname||'/'||c.conname AS symbol
 FROM pg_catalog.pg_constraint c
 LEFT JOIN pg_catalog.pg_class r ON r.oid=c.conrelid
 LEFT JOIN pg_catalog.pg_namespace n ON n.oid=c.connamespace
 WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest')
)
SELECT c.table_symbol::text AS relation, c.conname::text AS name,c.contype::text AS kind,
 c.condeferrable AS deferrable,c.condeferred AS deferred,c.conenforced AS enforced,
 c.convalidated AS validated,c.conislocal AS is_local,c.coninhcount::bigint AS inheritance_count,
 c.connoinherit AS no_inherit,c.conperiod AS period,(c.contypid=0) AS no_domain,
 (c.conparentid=0) AS no_parent,(c.conexclop IS NULL) AS no_exclusion,
 (c.confdelsetcols IS NULL) AS no_delete_set,
 CASE WHEN c.conindid=0 THEN NULL ELSE bi.symbol::text END AS backing_index,
 CASE WHEN c.confrelid=0 THEN NULL ELSE fr.symbol::text END AS referenced_relation,
 c.confupdtype::text AS update_action,c.confdeltype::text AS delete_action,c.confmatchtype::text AS match,
 COALESCE(pg_catalog.cardinality(c.conkey),0)::bigint AS key_count,
 (c.conkey IS NULL OR (pg_catalog.array_ndims(c.conkey)=1 AND pg_catalog.array_lower(c.conkey,1)=1 AND pg_catalog.cardinality(c.conkey)=pg_catalog.cardinality(c.conkey))) AS keys_well_formed,
 CASE WHEN c.contype='f' THEN ((pg_catalog.array_ndims(c.confkey)=1 AND pg_catalog.array_lower(c.confkey,1)=1 AND pg_catalog.cardinality(c.confkey)=pg_catalog.cardinality(c.conkey)) AND
 (pg_catalog.array_ndims(c.conpfeqop)=1 AND pg_catalog.array_lower(c.conpfeqop,1)=1 AND pg_catalog.cardinality(c.conpfeqop)=pg_catalog.cardinality(c.conkey)) AND
 (pg_catalog.array_ndims(c.conppeqop)=1 AND pg_catalog.array_lower(c.conppeqop,1)=1 AND pg_catalog.cardinality(c.conppeqop)=pg_catalog.cardinality(c.conkey)) AND
 (pg_catalog.array_ndims(c.conffeqop)=1 AND pg_catalog.array_lower(c.conffeqop,1)=1 AND pg_catalog.cardinality(c.conffeqop)=pg_catalog.cardinality(c.conkey)))
 ELSE (c.confkey IS NULL AND c.conpfeqop IS NULL AND c.conppeqop IS NULL AND c.conffeqop IS NULL) END AS foreign_arrays_valid,
 CASE WHEN c.contype='c' THEN CASE WHEN pg_catalog.octet_length(pg_catalog.pg_get_constraintdef(c.oid,false))<=8192 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(pg_catalog.pg_get_constraintdef(c.oid,false),'UTF8'))<=8192 THEN pg_catalog.encode(pg_catalog.convert_to(pg_catalog.pg_get_constraintdef(c.oid,false),'UTF8'),'hex') END END ELSE NULL END AS definition_hex,
 (c.conbin IS NULL) AS expression_absent,(c.connamespace=cr.relnamespace) AS namespace_linked
FROM cons c LEFT JOIN pg_catalog.pg_class cr ON cr.oid=c.conrelid LEFT JOIN ix bi ON bi.indexrelid=c.conindid
LEFT JOIN rels fr ON fr.oid=c.confrelid
LIMIT 513;
