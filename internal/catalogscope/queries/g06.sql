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
SELECT r.symbol::text AS relation,fr.symbol::text AS referenced_relation,c.symbol::text AS constraint,
 fn.nspname::text AS function_schema,f.proname::text AS function,(f.pronargs=0 AND f.prorettype='pg_catalog.trigger'::pg_catalog.regtype) AS function_signature,
 t.tgtype::bigint AS bits,t.tgenabled::text AS enabled,t.tgisinternal AS internal,
 t.tgdeferrable AS deferrable,t.tginitdeferred AS deferred,(t.tgparentid=0) AS no_parent,
 (t.tgnargs=0 AND pg_catalog.octet_length(t.tgargs)=0) AS no_args,
 (pg_catalog.cardinality(t.tgattr)=0) AS no_columns,(t.tgqual IS NULL) AS no_when,
 (t.tgoldtable IS NULL AND t.tgnewtable IS NULL) AS no_transition,
 i.symbol::text AS backing_index
FROM pg_catalog.pg_trigger t JOIN rels r ON r.oid=t.tgrelid
LEFT JOIN rels fr ON fr.oid=t.tgconstrrelid LEFT JOIN cons c ON c.oid=t.tgconstraint
LEFT JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid LEFT JOIN pg_catalog.pg_namespace fn ON fn.oid=f.pronamespace
LEFT JOIN ix i ON i.indexrelid=t.tgconstrindid LIMIT 513;
