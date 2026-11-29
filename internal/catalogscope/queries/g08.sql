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
, scoped AS (
 SELECT 'pg_catalog.pg_class'::pg_catalog.regclass AS classid,r.oid AS objid,'relation'::text AS kind,r.symbol AS symbol FROM rels r
 UNION ALL SELECT 'pg_catalog.pg_class'::pg_catalog.regclass,i.indexrelid,'index',i.symbol FROM ix i
 UNION ALL SELECT 'pg_catalog.pg_namespace'::pg_catalog.regclass,n.oid,'namespace',n.nspname FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest')
 UNION ALL SELECT 'pg_catalog.pg_constraint'::pg_catalog.regclass,c.oid,'constraint',c.symbol FROM cons c
 UNION ALL SELECT 'pg_catalog.pg_type'::pg_catalog.regclass,t.oid,'type',
 CASE WHEN t.oid=c.reltype THEN 'row:' ELSE 'array:' END||r.symbol
 FROM rels r JOIN pg_catalog.pg_class c ON c.oid=r.oid JOIN pg_catalog.pg_type rt ON rt.oid=c.reltype JOIN pg_catalog.pg_type t ON t.oid=c.reltype OR t.oid=rt.typarray
 UNION ALL SELECT 'pg_catalog.pg_proc'::pg_catalog.regclass,p.oid,'function',n.nspname||'.'||p.proname||'('||sig.args||')'
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 LEFT JOIN LATERAL (SELECT CASE WHEN pg_catalog.count(t.oid)=p.pronargs AND pg_catalog.bool_and(tn.nspname='pg_catalog') THEN pg_catalog.string_agg(tn.nspname||'.'||t.typname,',' ORDER BY k.i) END AS args
 FROM pg_catalog.generate_series(0,LEAST(p.pronargs,16)-1) k(i)
 LEFT JOIN pg_catalog.pg_type t ON t.oid=p.proargtypes[k.i] LEFT JOIN pg_catalog.pg_namespace tn ON tn.oid=t.typnamespace) sig ON true
 WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND p.pronargs BETWEEN 1 AND 16
 UNION ALL SELECT 'pg_catalog.pg_trigger'::pg_catalog.regclass,t.oid,'trigger',c.symbol||'/'||r.symbol||'/'||t.tgtype::text||'/'||fn.nspname||'.'||f.proname||'()'
 FROM pg_catalog.pg_trigger t JOIN rels r ON r.oid=t.tgrelid LEFT JOIN cons c ON c.oid=t.tgconstraint
 LEFT JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid LEFT JOIN pg_catalog.pg_namespace fn ON fn.oid=f.pronamespace
), trusted AS (
 SELECT 'pg_catalog.pg_type'::pg_catalog.regclass AS classid,t.oid AS objid,'builtin_type'::text AS kind,n.nspname||'.'||t.typname AS symbol FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='pg_catalog'
 UNION ALL SELECT 'pg_catalog.pg_collation'::pg_catalog.regclass,c.oid,'builtin_collation',n.nspname||'.'||c.collname FROM pg_catalog.pg_collation c JOIN pg_catalog.pg_namespace n ON n.oid=c.collnamespace WHERE n.nspname='pg_catalog'
 UNION ALL SELECT 'pg_catalog.pg_namespace'::pg_catalog.regclass,n.oid,'builtin_namespace',n.nspname FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('pg_catalog','pg_toast')
 UNION ALL SELECT 'pg_catalog.pg_language'::pg_catalog.regclass,l.oid,'builtin_language',l.lanname FROM pg_catalog.pg_language l WHERE l.lanname IN ('sql','internal','c')
 UNION ALL SELECT 'pg_catalog.pg_opclass'::pg_catalog.regclass,o.oid,'builtin_opclass',n.nspname||'.'||o.opcname||'/'||am.amname FROM pg_catalog.pg_opclass o JOIN pg_catalog.pg_namespace n ON n.oid=o.opcnamespace JOIN pg_catalog.pg_am am ON am.oid=o.opcmethod WHERE n.nspname='pg_catalog'
 UNION ALL SELECT 'pg_catalog.pg_opfamily'::pg_catalog.regclass,o.oid,'builtin_opfamily',n.nspname||'.'||o.opfname||'/'||am.amname FROM pg_catalog.pg_opfamily o JOIN pg_catalog.pg_namespace n ON n.oid=o.opfnamespace JOIN pg_catalog.pg_am am ON am.oid=o.opfmethod WHERE n.nspname='pg_catalog'
 UNION ALL SELECT 'pg_catalog.pg_proc'::pg_catalog.regclass,p.oid,'builtin_function',n.nspname||'.'||p.proname||'('||CASE WHEN p.pronargs=0 THEN '' ELSE sig.args END||')'
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 LEFT JOIN LATERAL (SELECT CASE WHEN pg_catalog.count(t.oid)=p.pronargs AND pg_catalog.bool_and(tn.nspname='pg_catalog') THEN pg_catalog.string_agg(tn.nspname||'.'||t.typname,',' ORDER BY k.i) END AS args FROM pg_catalog.generate_series(0,LEAST(p.pronargs,16)-1) k(i) LEFT JOIN pg_catalog.pg_type t ON t.oid=p.proargtypes[k.i] LEFT JOIN pg_catalog.pg_namespace tn ON tn.oid=t.typnamespace) sig ON true WHERE n.nspname='pg_catalog' AND p.pronargs<=16
 UNION ALL SELECT 'pg_catalog.pg_operator'::pg_catalog.regclass,o.oid,'builtin_operator',n.nspname||'.'||o.oprname||'('||CASE WHEN o.oprleft=0 THEN '-' ELSE ln.nspname||'.'||lt.typname END||','||CASE WHEN o.oprright=0 THEN '-' ELSE rn.nspname||'.'||rt.typname END||')' FROM pg_catalog.pg_operator o JOIN pg_catalog.pg_namespace n ON n.oid=o.oprnamespace LEFT JOIN pg_catalog.pg_type lt ON lt.oid=o.oprleft LEFT JOIN pg_catalog.pg_namespace ln ON ln.oid=lt.typnamespace LEFT JOIN pg_catalog.pg_type rt ON rt.oid=o.oprright LEFT JOIN pg_catalog.pg_namespace rn ON rn.oid=rt.typnamespace WHERE n.nspname='pg_catalog'
), objects AS (SELECT * FROM scoped UNION ALL SELECT * FROM trusted)

SELECT o.kind::text AS kind,CASE WHEN pg_catalog.octet_length(o.symbol)<=2048 THEN o.symbol::text END AS object,
 CASE WHEN d.objsubid=0 THEN NULL ELSE a.attname::text END AS column_name,
 (d.objsubid=0 OR a.attname IS NOT NULL) AS column_resolved,
 r.kind::text AS referenced_kind,CASE WHEN pg_catalog.octet_length(r.symbol)<=2048 THEN r.symbol::text END AS referenced_object,
 CASE WHEN d.refobjsubid=0 THEN NULL ELSE ra.attname::text END AS referenced_column,
 (d.refobjsubid=0 OR ra.attname IS NOT NULL) AS referenced_column_resolved,d.deptype::text AS dependency
FROM pg_catalog.pg_depend d JOIN scoped s ON d.refclassid=s.classid AND d.refobjid=s.objid
LEFT JOIN objects o ON o.classid=d.classid AND o.objid=d.objid
LEFT JOIN objects r ON r.classid=d.refclassid AND r.objid=d.refobjid
LEFT JOIN pg_catalog.pg_attribute a ON d.classid='pg_catalog.pg_class'::pg_catalog.regclass AND a.attrelid=d.objid AND a.attnum=d.objsubid AND NOT a.attisdropped
LEFT JOIN pg_catalog.pg_attribute ra ON d.refclassid='pg_catalog.pg_class'::pg_catalog.regclass AND ra.attrelid=d.refobjid AND ra.attnum=d.refobjsubid AND NOT ra.attisdropped
WHERE true AND NOT EXISTS (SELECT 1 FROM scoped q WHERE q.classid=d.classid AND q.objid=d.objid) LIMIT 2049;
