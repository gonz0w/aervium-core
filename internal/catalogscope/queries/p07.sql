WITH relations AS (SELECT c.*,n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind='r'), objects AS (
 SELECT 'database'::text kind,''::text schema,'target_database'::text name,''::text subname,d.datacl acl,d.datdba owner,'d'::"char" class FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()
 UNION ALL SELECT 'schema','',n.nspname,'',n.nspacl,n.nspowner,'n' FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') OR n.nspname='public'
 UNION ALL SELECT 'table',c.nspname,c.relname,'',c.relacl,c.relowner,'r' FROM relations c
 UNION ALL SELECT 'column',c.nspname,c.relname,a.attname,a.attacl,c.relowner,'c' FROM relations c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'row',c.nspname,c.relname,'',t.typacl,t.typowner,'T' FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype
 UNION ALL SELECT 'array',c.nspname,c.relname,'',a.typacl,a.typowner,'T' FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype JOIN pg_catalog.pg_type a ON a.oid=t.typarray
 UNION ALL SELECT 'function',n.nspname,p.proname,'',p.proacl,p.proowner,'f' FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest')
)
, rights AS (
SELECT x.*,r.oid role_id,r.rolname::text role,v.privilege FROM objects x CROSS JOIN (SELECT r.oid,r.rolname FROM pg_catalog.pg_roles r WHERE r.rolname IN ('aervium_runtime','aervium_migrator','aervium_storage_owner','aervium_bookkeeping_executor')) r
CROSS JOIN (VALUES ('CONNECT'),('CREATE'),('TEMPORARY'),('USAGE'),('EXECUTE')) v(privilege)
WHERE x.kind='database' AND v.privilege IN ('CONNECT','CREATE','TEMPORARY') OR x.kind='schema' AND v.privilege IN ('USAGE','CREATE') OR x.kind IN ('row','array') AND v.privilege='USAGE' OR x.kind='function' AND v.privilege='EXECUTE'
), linked AS (
SELECT x.*,CASE x.kind WHEN 'database' THEN (SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
WHEN 'schema' THEN (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname=x.name)
WHEN 'row' THEN (SELECT c.reltype FROM relations c WHERE c.relname=x.name AND c.nspname=x.schema)
WHEN 'array' THEN (SELECT t.typarray FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype WHERE c.relname=x.name AND c.nspname=x.schema)
WHEN 'function' THEN (SELECT p.oid FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE p.proname=x.name AND n.nspname=x.schema) END id FROM rights x)
SELECT x.kind,x.schema,x.name,x.role,x.privilege,
 CASE x.kind WHEN 'database' THEN pg_catalog.has_database_privilege(x.role_id,x.id,x.privilege) WHEN 'schema' THEN pg_catalog.has_schema_privilege(x.role_id,x.id,x.privilege) WHEN 'function' THEN pg_catalog.has_function_privilege(x.role_id,x.id,x.privilege) ELSE pg_catalog.has_type_privilege(x.role_id,x.id,x.privilege) END AS allowed,
 CASE x.kind WHEN 'database' THEN pg_catalog.has_database_privilege(x.role_id,x.id,x.privilege||' WITH GRANT OPTION') WHEN 'schema' THEN pg_catalog.has_schema_privilege(x.role_id,x.id,x.privilege||' WITH GRANT OPTION') WHEN 'function' THEN pg_catalog.has_function_privilege(x.role_id,x.id,x.privilege||' WITH GRANT OPTION') ELSE pg_catalog.has_type_privilege(x.role_id,x.id,x.privilege||' WITH GRANT OPTION') END AS grantable
FROM linked x LIMIT 213;
