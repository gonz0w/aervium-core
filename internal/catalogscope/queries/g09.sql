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
SELECT (
 EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite x JOIN rels r ON r.oid=x.ev_class) OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_policy x JOIN rels r ON r.oid=x.polrelid) OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_attrdef x JOIN rels r ON r.oid=x.adrelid) OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_inherits x WHERE x.inhrelid IN (SELECT oid FROM rels) OR x.inhparent IN (SELECT oid FROM rels)) OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_partitioned_table x JOIN rels r ON r.oid=x.partrelid) OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind NOT IN ('r','i')) OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND f.prokind<>'f') OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND t.typtype='d') OR
 EXISTS(SELECT 1 FROM pg_catalog.pg_depend d JOIN cons c ON d.objid=c.oid AND d.classid='pg_catalog.pg_constraint'::pg_catalog.regclass WHERE d.deptype IN ('e','x'))
) AS forbidden_structure LIMIT 1;
