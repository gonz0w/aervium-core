WITH relations AS (SELECT c.*,n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind='r'), selected AS (
 SELECT 'row'::text kind,c.relname::text name,t.* FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype
 UNION ALL SELECT 'array',c.relname::text,a.* FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype JOIN pg_catalog.pg_type a ON a.oid=t.typarray
 UNION ALL SELECT 'unknown',t.typname::text,t.* FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
 WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest')
 AND NOT EXISTS (SELECT 1 FROM relations c JOIN pg_catalog.pg_type r ON r.oid=c.reltype WHERE t.oid IN (r.oid,r.typarray))
 UNION ALL SELECT 'builtin',t.typname::text,t.* FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='pg_catalog' AND t.typname IN ('bool','int2','int4','int8','bytea','text','record','oid')
)
, links AS (
 SELECT t.kind,t.name,v.use,v.id FROM selected t CROSS JOIN LATERAL (VALUES
 ('input',t.typinput::oid),('output',t.typoutput::oid),('receive',t.typreceive::oid),('send',t.typsend::oid),
 ('modifier_input',t.typmodin::oid),('modifier_output',t.typmodout::oid),('analyze',t.typanalyze::oid),('subscript',t.typsubscript::oid)) v(use,id)
)
SELECT l.kind,l.name,l.use,(l.id=0) AS absent,n.nspname::text AS function_schema,p.proname::text AS function_name,
 CASE WHEN pg_catalog.octet_length(pg_catalog.pg_get_function_identity_arguments(p.oid))<=1024
 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(pg_catalog.pg_get_function_identity_arguments(p.oid),'UTF8'))<=1024
 THEN pg_catalog.encode(pg_catalog.convert_to(pg_catalog.pg_get_function_identity_arguments(p.oid),'UTF8'),'hex') ELSE NULL END ELSE NULL END AS arguments_hex,
 p.pronargs::bigint AS input_count,sig.arguments::text AS arguments,sig.resolved AS arguments_resolved,
 rn.nspname::text AS result_schema,rt.typname::text AS result_name,p.prokind::text AS function_kind,p.prosecdef AS security_definer
FROM links l LEFT JOIN pg_catalog.pg_proc p ON p.oid=l.id LEFT JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
LEFT JOIN LATERAL (
 SELECT CASE WHEN p.pronargs=0 THEN '' WHEN p.pronargs BETWEEN 1 AND 16 AND pg_catalog.count(at.oid)=p.pronargs AND pg_catalog.bool_and(an.nspname='pg_catalog')
 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.string_agg(an.nspname||'.'||at.typname,',' ORDER BY k.ordinal))<=2048 THEN pg_catalog.string_agg(an.nspname||'.'||at.typname,',' ORDER BY k.ordinal) END END AS arguments,
 CASE WHEN p.oid IS NULL THEN NULL ELSE p.pronargs BETWEEN 0 AND 16 AND pg_catalog.count(at.oid)=p.pronargs AND COALESCE(pg_catalog.bool_and(an.nspname='pg_catalog'),true) END AS resolved
 FROM pg_catalog.generate_series(0,LEAST(p.pronargs,16)-1) k(ordinal)
 LEFT JOIN pg_catalog.pg_type at ON at.oid=p.proargtypes[k.ordinal] LEFT JOIN pg_catalog.pg_namespace an ON an.oid=at.typnamespace
) sig ON true
LEFT JOIN pg_catalog.pg_type rt ON rt.oid=p.prorettype LEFT JOIN pg_catalog.pg_namespace rn ON rn.oid=rt.typnamespace
LIMIT 353;
