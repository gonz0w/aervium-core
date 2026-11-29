SELECT
  CASE WHEN r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  ) THEN r.rolname::text ELSE NULL END AS name,
  r.rolsuper AS superuser,
  r.rolinherit AS inherit,
  r.rolcreaterole AS create_role,
  r.rolcreatedb AS create_database,
  r.rolcanlogin AS login,
  r.rolreplication AS replication,
  r.rolbypassrls AS bypass_rls,
  r.rolconnlimit::bigint AS connection_limit,
  (r.rolvaliduntil IS NULL) AS valid_until_absent,
  (r.rolconfig IS NULL) AS configuration_absent
FROM pg_catalog.pg_roles AS r
WHERE pg_catalog.left(r.rolname::text, 8) = 'aervium_'
LIMIT 5;
