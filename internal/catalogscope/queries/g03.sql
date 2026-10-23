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
SELECT i.symbol::text AS name,k.ordinal::bigint AS ordinal,
 CASE WHEN i.indkey[k.ordinal-1]=0 THEN NULL ELSE a.attname::text END AS column_name,
 (i.indkey[k.ordinal-1]=0) AS expression,
 an.nspname::text AS type_schema,at.typname::text AS type,
 onsp.nspname::text AS opclass_schema,oc.opcname::text AS opclass,
 fn.nspname::text AS opfamily_schema,ofam.opfname::text AS opfamily,
 itn.nspname::text AS input_type_schema,it.typname::text AS input_type,
 am.amname::text AS opclass_method,fam_am.amname::text AS opfamily_method,oc.opcdefault AS opclass_default,(oc.opckeytype=0) AS key_type_absent,
 kt.nspname::text AS key_type_schema,kty.typname::text AS key_type,
 (i.indcollation[k.ordinal-1]=0) AS collation_absent,cn.nspname::text AS collation_schema,co.collname::text AS collation,
 i.indoption[k.ordinal-1]::bigint AS options,(i.indoption[k.ordinal-1]&1)<>0 AS descending,
 (i.indoption[k.ordinal-1]&2)<>0 AS nulls_first,
 ia.attname::text AS attribute_name,ia.attstorage::text AS storage,
 (ia.atttypmod=-1 AND ia.attndims=0 AND ia.attislocal AND ia.attinhcount=0 AND NOT ia.attnotnull
 AND NOT ia.atthasdef AND NOT ia.atthasmissing AND ia.attmissingval IS NULL AND ia.attidentity=''::"char"
 AND ia.attgenerated=''::"char" AND ia.attoptions IS NULL AND ia.attfdwoptions IS NULL AND ia.attacl IS NULL
 AND ia.attcompression=''::"char" AND ia.attcollation=i.indcollation[k.ordinal-1]) AS attribute_plain,
 (ia.attlen=at.typlen AND ia.attbyval=at.typbyval AND ia.attalign=at.typalign) AS layout_matches_type
FROM ix i CROSS JOIN LATERAL pg_catalog.generate_series(1,LEAST(i.indnatts,32)) k(ordinal)
LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=i.indkey[k.ordinal-1] AND NOT a.attisdropped
LEFT JOIN pg_catalog.pg_attribute ia ON ia.attrelid=i.indexrelid AND ia.attnum=k.ordinal AND NOT ia.attisdropped
LEFT JOIN pg_catalog.pg_type at ON at.oid=ia.atttypid LEFT JOIN pg_catalog.pg_namespace an ON an.oid=at.typnamespace
LEFT JOIN pg_catalog.pg_opclass oc ON oc.oid=i.indclass[k.ordinal-1]
LEFT JOIN pg_catalog.pg_namespace onsp ON onsp.oid=oc.opcnamespace
LEFT JOIN pg_catalog.pg_opfamily ofam ON ofam.oid=oc.opcfamily LEFT JOIN pg_catalog.pg_namespace fn ON fn.oid=ofam.opfnamespace
LEFT JOIN pg_catalog.pg_type it ON it.oid=oc.opcintype LEFT JOIN pg_catalog.pg_namespace itn ON itn.oid=it.typnamespace
LEFT JOIN pg_catalog.pg_type kty ON kty.oid=oc.opckeytype LEFT JOIN pg_catalog.pg_namespace kt ON kt.oid=kty.typnamespace
LEFT JOIN pg_catalog.pg_am am ON am.oid=oc.opcmethod LEFT JOIN pg_catalog.pg_am fam_am ON fam_am.oid=ofam.opfmethod
LEFT JOIN pg_catalog.pg_collation co ON co.oid=i.indcollation[k.ordinal-1] LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid=co.collnamespace
LIMIT 4097;
