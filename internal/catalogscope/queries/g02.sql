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
SELECT i.symbol::text AS name,i.table_symbol::text AS relation,i.generated AS generated,
 n.nspname::text AS schema,r.rolname::text AS owner,c.relkind::text AS kind,c.relpersistence::text AS persistence,
 am.amname::text AS access_method,i.indnatts::bigint AS attribute_count,i.indnkeyatts::bigint AS key_count,
 i.indisunique AS unique,i.indnullsnotdistinct AS nulls_not_distinct,i.indisprimary AS primary,
 i.indisexclusion AS exclusion,i.indimmediate AS immediate,i.indisclustered AS clustered,
 i.indisvalid AS valid,i.indcheckxmin AS check_xmin,i.indisready AS ready,i.indislive AS live,
 i.indisreplident AS replica_identity,(c.reloptions IS NULL) AS no_options,(c.reltablespace=0) AS default_tablespace,
 (pg_catalog.cardinality(i.indkey)=i.indnatts AND pg_catalog.array_lower(i.indkey,1)=0 AND
 pg_catalog.cardinality(i.indclass)=i.indnkeyatts AND pg_catalog.array_lower(i.indclass,1)=0 AND
 pg_catalog.cardinality(i.indcollation)=i.indnkeyatts AND pg_catalog.array_lower(i.indcollation,1)=0 AND
 pg_catalog.cardinality(i.indoption)=i.indnkeyatts AND pg_catalog.array_lower(i.indoption,1)=0) AS arrays_valid,
 CASE WHEN pg_catalog.octet_length(pg_catalog.pg_get_expr(i.indexprs,i.indrelid,false))<=8192 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(pg_catalog.pg_get_expr(i.indexprs,i.indrelid,false),'UTF8'))<=8192 THEN pg_catalog.encode(pg_catalog.convert_to(pg_catalog.pg_get_expr(i.indexprs,i.indrelid,false),'UTF8'),'hex') END END AS expressions_hex,
 CASE WHEN pg_catalog.octet_length(pg_catalog.pg_get_expr(i.indpred,i.indrelid,false))<=8192 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(pg_catalog.pg_get_expr(i.indpred,i.indrelid,false),'UTF8'))<=8192 THEN pg_catalog.encode(pg_catalog.convert_to(pg_catalog.pg_get_expr(i.indpred,i.indrelid,false),'UTF8'),'hex') END END AS predicate_hex,
 (i.indexprs IS NULL) AS expressions_absent,(i.indpred IS NULL) AS predicate_absent,
 (c.relnatts=i.indnatts AND (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM pg_catalog.pg_attribute ca WHERE ca.attrelid=c.oid AND ca.attnum>0 LIMIT 33) attrs)=i.indnatts) AS attribute_catalog_valid,
 (c.relacl IS NULL) AS acl_default,(pg_catalog.cardinality(c.relacl)=0) AS acl_empty
FROM ix i LEFT JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
LEFT JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
LEFT JOIN pg_catalog.pg_roles r ON r.oid=c.relowner LEFT JOIN pg_catalog.pg_am am ON am.oid=c.relam
LIMIT 257;
