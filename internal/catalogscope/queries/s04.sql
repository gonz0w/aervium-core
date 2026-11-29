SELECT n.nspname::text AS schema, c.relname::text AS name,
  r.rolname::text AS owner, c.relkind::text AS kind,
  c.relpersistence::text AS persistence
FROM pg_catalog.pg_class AS c
LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
WHERE n.nspname IN ('aervium_audit', 'aervium_bookkeeping', 'aervium_endpoint',
  'aervium_identity', 'aervium_manifest') AND c.relkind <> 'i'
LIMIT 19;
