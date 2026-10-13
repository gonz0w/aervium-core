WITH limits AS (SELECT <remaining_ms>::pg_catalog.int4 AS ms)
SELECT
  pg_catalog.current_setting('transaction_read_only') = 'on' AS read_only,
  pg_catalog.current_setting('transaction_isolation') = 'repeatable read' AS repeatable_read,
  pg_catalog.current_setting('client_encoding') = 'UTF8' AS client_encoding,
  pg_catalog.current_setting('standard_conforming_strings') = 'on' AS standard_strings,
  pg_catalog.current_setting('search_path') = 'pg_catalog' AS search_path,
  pg_catalog.current_setting('TimeZone') = 'UTC' AS timezone,
  pg_catalog.current_setting('DateStyle') = 'ISO, YMD' AS datestyle,
  (pg_catalog.current_setting('statement_timeout')::pg_catalog.interval > interval '0 milliseconds'
   AND pg_catalog.current_setting('statement_timeout')::pg_catalog.interval <= limits.ms * interval '1 millisecond') AS statement_timeout,
  (pg_catalog.current_setting('lock_timeout')::pg_catalog.interval > interval '0 milliseconds'
   AND pg_catalog.current_setting('lock_timeout')::pg_catalog.interval <= limits.ms * interval '1 millisecond') AS lock_timeout
FROM limits;
