WITH relations AS (SELECT c.*,n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind='r')
SELECT c.nspname::text AS schema,c.relname::text AS name,r.rolname::text AS role,v.privilege,
 pg_catalog.has_table_privilege(r.oid,c.oid,v.privilege) AS allowed,
 pg_catalog.has_table_privilege(r.oid,c.oid,v.privilege||' WITH GRANT OPTION') AS grantable
FROM relations c CROSS JOIN (SELECT r.oid,r.rolname FROM pg_catalog.pg_roles r WHERE r.rolname IN ('aervium_runtime','aervium_migrator','aervium_storage_owner','aervium_bookkeeping_executor')) r CROSS JOIN (VALUES ('SELECT'),('INSERT'),('DELETE'),('UPDATE'),('TRUNCATE'),('REFERENCES'),('TRIGGER'),('MAINTAIN')) v(privilege) LIMIT 577;
