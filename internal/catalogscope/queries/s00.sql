SELECT
  CASE WHEN session_user IN ('aervium_runtime', 'aervium_migrator')
    THEN session_user::text ELSE NULL END AS peer,
  (current_user = session_user) AS identity_equal,
  (pg_catalog.current_database() = 'aervium_fixture') AS target_equal,
  (pg_catalog.current_setting('server_version_num') = '180006') AS version_equal,
  (pg_catalog.current_setting('fsync') = 'on' AND
   pg_catalog.current_setting('full_page_writes') = 'on' AND
   pg_catalog.current_setting('synchronous_commit') = 'on') AS flush_equal;
