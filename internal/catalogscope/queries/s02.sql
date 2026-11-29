SELECT n.nspname::text AS name, r.rolname::text AS owner,
  (n.nspacl IS NULL) AS acl_default,
  (pg_catalog.cardinality(n.nspacl) = 0) AS acl_empty,
  pg_catalog.has_schema_privilege('aervium_runtime', n.oid, 'USAGE') AS runtime_usage,
  pg_catalog.has_schema_privilege('aervium_migrator', n.oid, 'USAGE') AS migrator_usage,
  pg_catalog.has_schema_privilege('aervium_runtime', n.oid, 'CREATE') AS runtime_create,
  pg_catalog.has_schema_privilege('aervium_migrator', n.oid, 'CREATE') AS migrator_create,
  pg_catalog.has_schema_privilege('aervium_bookkeeping_executor', n.oid, 'USAGE') AS executor_usage,
  pg_catalog.has_schema_privilege('aervium_bookkeeping_executor', n.oid, 'CREATE') AS executor_create
FROM pg_catalog.pg_namespace AS n
LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = n.nspowner
WHERE pg_catalog.starts_with(n.nspname::text, 'aervium_') OR n.nspname = 'public'
  OR r.rolname IN ('aervium_storage_owner', 'aervium_bookkeeping_executor',
                  'aervium_runtime', 'aervium_migrator')
LIMIT 7;
