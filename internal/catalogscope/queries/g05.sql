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
SELECT r.symbol::text AS relation,a.attnum::bigint AS ordinal,a.attname::text AS name,
 tn.nspname::text AS type_schema,t.typname::text AS type,a.attnotnull AS not_null,
 a.attstorage::text AS storage,(a.attcompression=''::"char") AS default_compression,
 (a.atttypmod=-1 AND a.attndims=0 AND a.attislocal AND a.attinhcount=0 AND NOT a.attisdropped
 AND NOT a.atthasdef AND NOT a.atthasmissing AND a.attmissingval IS NULL AND a.attidentity=''::"char"
 AND a.attgenerated=''::"char" AND a.attcollation=0 AND a.attoptions IS NULL AND a.attfdwoptions IS NULL AND a.attacl IS NULL) AS plain
FROM rels r JOIN pg_catalog.pg_attribute a ON a.attrelid=r.oid AND a.attnum>0
LEFT JOIN pg_catalog.pg_type t ON t.oid=a.atttypid LEFT JOIN pg_catalog.pg_namespace tn ON tn.oid=t.typnamespace
WHERE r.generated LIMIT 55;
