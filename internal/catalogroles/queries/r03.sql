SELECT true AS forbidden_setting
FROM pg_catalog.pg_db_role_setting AS s
WHERE s.setrole IN (
  SELECT r.oid FROM pg_catalog.pg_roles AS r
  WHERE r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  )
) OR s.setdatabase = (
  SELECT d.oid FROM pg_catalog.pg_database AS d
  WHERE d.datname = pg_catalog.current_database()
) OR (s.setrole = 0 AND s.setdatabase = 0)
LIMIT 1;
