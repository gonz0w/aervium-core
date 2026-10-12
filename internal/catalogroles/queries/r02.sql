SELECT true AS forbidden_membership
FROM pg_catalog.pg_auth_members AS m
WHERE m.roleid IN (
  SELECT r.oid FROM pg_catalog.pg_roles AS r
  WHERE r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  )
) OR m.member IN (
  SELECT r.oid FROM pg_catalog.pg_roles AS r
  WHERE r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  )
)
LIMIT 1;
