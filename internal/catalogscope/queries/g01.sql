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
SELECT c.table_symbol::text AS relation,c.conname::text AS name,k.ordinal::bigint AS ordinal,
 a.attname::text AS column_name,tn.nspname::text AS type_schema,t.typname::text AS type,
 fa.attname::text AS referenced_column,ftn.nspname::text AS referenced_type_schema,ft.typname::text AS referenced_type,
 ons_pf.nspname::text AS pf_schema,
 o_pf.oprname::text AS pf_name,
 ln_pf.nspname::text AS pf_left_schema,
 lt_pf.typname::text AS pf_left,
 rn_pf.nspname::text AS pf_right_schema,
 rt_pf.typname::text AS pf_right,
 ons_pp.nspname::text AS pp_schema,
 o_pp.oprname::text AS pp_name,
 ln_pp.nspname::text AS pp_left_schema,
 lt_pp.typname::text AS pp_left,
 rn_pp.nspname::text AS pp_right_schema,
 rt_pp.typname::text AS pp_right,
 ons_ff.nspname::text AS ff_schema,
 o_ff.oprname::text AS ff_name,
 ln_ff.nspname::text AS ff_left_schema,
 lt_ff.typname::text AS ff_left,
 rn_ff.nspname::text AS ff_right_schema,
 rt_ff.typname::text AS ff_right
FROM cons c CROSS JOIN LATERAL pg_catalog.generate_series(1,LEAST(COALESCE(pg_catalog.cardinality(c.conkey),0),32)) AS k(ordinal)
LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=c.conkey[k.ordinal] AND NOT a.attisdropped
LEFT JOIN pg_catalog.pg_type t ON t.oid=a.atttypid LEFT JOIN pg_catalog.pg_namespace tn ON tn.oid=t.typnamespace
LEFT JOIN pg_catalog.pg_attribute fa ON fa.attrelid=c.confrelid AND fa.attnum=c.confkey[k.ordinal] AND NOT fa.attisdropped
LEFT JOIN pg_catalog.pg_type ft ON ft.oid=fa.atttypid LEFT JOIN pg_catalog.pg_namespace ftn ON ftn.oid=ft.typnamespace
LEFT JOIN pg_catalog.pg_operator o_pf ON o_pf.oid=c.conpfeqop[k.ordinal]
LEFT JOIN pg_catalog.pg_namespace ons_pf ON ons_pf.oid=o_pf.oprnamespace
LEFT JOIN pg_catalog.pg_type lt_pf ON lt_pf.oid=o_pf.oprleft
LEFT JOIN pg_catalog.pg_namespace ln_pf ON ln_pf.oid=lt_pf.typnamespace
LEFT JOIN pg_catalog.pg_type rt_pf ON rt_pf.oid=o_pf.oprright
LEFT JOIN pg_catalog.pg_namespace rn_pf ON rn_pf.oid=rt_pf.typnamespace
LEFT JOIN pg_catalog.pg_operator o_pp ON o_pp.oid=c.conppeqop[k.ordinal]
LEFT JOIN pg_catalog.pg_namespace ons_pp ON ons_pp.oid=o_pp.oprnamespace
LEFT JOIN pg_catalog.pg_type lt_pp ON lt_pp.oid=o_pp.oprleft
LEFT JOIN pg_catalog.pg_namespace ln_pp ON ln_pp.oid=lt_pp.typnamespace
LEFT JOIN pg_catalog.pg_type rt_pp ON rt_pp.oid=o_pp.oprright
LEFT JOIN pg_catalog.pg_namespace rn_pp ON rn_pp.oid=rt_pp.typnamespace
LEFT JOIN pg_catalog.pg_operator o_ff ON o_ff.oid=c.conffeqop[k.ordinal]
LEFT JOIN pg_catalog.pg_namespace ons_ff ON ons_ff.oid=o_ff.oprnamespace
LEFT JOIN pg_catalog.pg_type lt_ff ON lt_ff.oid=o_ff.oprleft
LEFT JOIN pg_catalog.pg_namespace ln_ff ON ln_ff.oid=lt_ff.typnamespace
LEFT JOIN pg_catalog.pg_type rt_ff ON rt_ff.oid=o_ff.oprright
LEFT JOIN pg_catalog.pg_namespace rn_ff ON rn_ff.oid=rt_ff.typnamespace
LIMIT 4097;
