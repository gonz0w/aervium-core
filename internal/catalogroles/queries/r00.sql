SELECT
  CASE WHEN session_user IN ('aervium_runtime', 'aervium_migrator')
    THEN session_user::text ELSE NULL END AS peer,
  (current_user = session_user) AS identity_equal,
  (pg_catalog.current_database() = 'aervium_fixture') AS target_equal,
  (pg_catalog.current_setting('server_version_num') = '180006') AS version_equal,
  (SELECT pg_catalog.count(*) FROM (
    SELECT 1 FROM pg_catalog.pg_database AS d
    WHERE d.datname = pg_catalog.current_database()
    LIMIT 2
  ) AS bounded_target) AS target_count;
