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
SELECT a.schema_name||'.'||a.relname AS parent,(a.reltoastrelid<>0) AS present,
 n.nspname::text AS schema,r.rolname::text AS owner,t.relkind::text AS kind,t.relpersistence::text AS persistence,
 am.amname::text AS access_method,t.relnatts::bigint AS attribute_count,
 CASE WHEN a.reltoastrelid=0 THEN NULL ELSE (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM pg_catalog.pg_class p WHERE p.reltoastrelid=t.oid LIMIT 2) x)=1 END AS unique_parent,
 CASE WHEN a.reltoastrelid=0 THEN NULL ELSE (t.reltoastrelid=0 AND t.reloftype=0 AND t.relrewrite=0 AND t.relpartbound IS NULL) END AS plain,
 CASE WHEN a.reltoastrelid=0 THEN NULL ELSE (t.reloptions IS NULL) END AS no_options,
 CASE WHEN a.reltoastrelid=0 THEN NULL ELSE (t.reltablespace=0) END AS default_tablespace,
 CASE WHEN a.reltoastrelid=0 THEN NULL ELSE (NOT t.relhasrules AND NOT t.relhastriggers AND NOT t.relhassubclass AND NOT t.relrowsecurity AND NOT t.relforcerowsecurity AND NOT t.relisshared AND NOT t.relispartition) END AS no_features,
 (t.relacl IS NULL) AS acl_default,(pg_catalog.cardinality(t.relacl)=0) AS acl_empty
FROM app a LEFT JOIN pg_catalog.pg_class t ON t.oid=a.reltoastrelid
LEFT JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace LEFT JOIN pg_catalog.pg_roles r ON r.oid=t.relowner
LEFT JOIN pg_catalog.pg_am am ON am.oid=t.relam LIMIT 19;
