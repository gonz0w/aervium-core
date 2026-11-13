WITH relations AS (SELECT c.*,n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind='r'), objects AS (
 SELECT 'database'::text kind,''::text schema,'target_database'::text name,''::text subname,d.datacl acl,d.datdba owner,'d'::"char" class FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()
 UNION ALL SELECT 'schema','',n.nspname,'',n.nspacl,n.nspowner,'n' FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') OR n.nspname='public'
 UNION ALL SELECT 'table',c.nspname,c.relname,'',c.relacl,c.relowner,'r' FROM relations c
 UNION ALL SELECT 'column',c.nspname,c.relname,a.attname,a.attacl,c.relowner,'c' FROM relations c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'row',c.nspname,c.relname,'',t.typacl,t.typowner,'T' FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype
 UNION ALL SELECT 'array',c.nspname,c.relname,'',a.typacl,a.typowner,'T' FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype JOIN pg_catalog.pg_type a ON a.oid=t.typarray
 UNION ALL SELECT 'function',n.nspname,p.proname,'',p.proacl,p.proowner,'f' FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest')
)
SELECT x.kind,x.schema,x.name,x.subname,o.rolname::text AS owner,(x.acl IS NULL) AS acl_default,
 CASE WHEN x.acl IS NULL THEN NULL ELSE pg_catalog.cardinality(x.acl)=0 END AS acl_empty
FROM objects x LEFT JOIN pg_catalog.pg_roles o ON o.oid=x.owner LIMIT 220;
