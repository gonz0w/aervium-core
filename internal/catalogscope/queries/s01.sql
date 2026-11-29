SELECT r.rolname::text AS owner,
  pg_catalog.pg_encoding_to_char(d.encoding)::text AS encoding,
  d.datlocprovider::text AS locale_provider,
  ((d.datcollate IS NULL OR CASE WHEN pg_catalog.octet_length(d.datcollate) <= 4096 THEN pg_catalog.octet_length(pg_catalog.convert_to(d.datcollate, 'UTF8')) <= 4096 ELSE false END) AND
   (d.datctype IS NULL OR CASE WHEN pg_catalog.octet_length(d.datctype) <= 4096 THEN pg_catalog.octet_length(pg_catalog.convert_to(d.datctype, 'UTF8')) <= 4096 ELSE false END) AND
   (d.datlocale IS NULL OR CASE WHEN pg_catalog.octet_length(d.datlocale) <= 4096 THEN pg_catalog.octet_length(pg_catalog.convert_to(d.datlocale, 'UTF8')) <= 4096 ELSE false END) AND
   (d.daticurules IS NULL OR CASE WHEN pg_catalog.octet_length(d.daticurules) <= 4096 THEN pg_catalog.octet_length(pg_catalog.convert_to(d.daticurules, 'UTF8')) <= 4096 ELSE false END) AND
   (d.datcollversion IS NULL OR CASE WHEN pg_catalog.octet_length(d.datcollversion) <= 4096 THEN pg_catalog.octet_length(pg_catalog.convert_to(d.datcollversion, 'UTF8')) <= 4096 ELSE false END)) AS locale_within_limit,
  CASE WHEN pg_catalog.octet_length(d.datcollate) <= 4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(d.datcollate, 'UTF8')) <= 4096 THEN pg_catalog.encode(pg_catalog.convert_to(d.datcollate, 'UTF8'), 'hex') ELSE NULL END ELSE NULL END AS collate_hex,
  CASE WHEN pg_catalog.octet_length(d.datctype) <= 4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(d.datctype, 'UTF8')) <= 4096 THEN pg_catalog.encode(pg_catalog.convert_to(d.datctype, 'UTF8'), 'hex') ELSE NULL END ELSE NULL END AS ctype_hex,
  CASE WHEN pg_catalog.octet_length(d.datlocale) <= 4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(d.datlocale, 'UTF8')) <= 4096 THEN pg_catalog.encode(pg_catalog.convert_to(d.datlocale, 'UTF8'), 'hex') ELSE NULL END ELSE NULL END AS locale_hex,
  CASE WHEN pg_catalog.octet_length(d.daticurules) <= 4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(d.daticurules, 'UTF8')) <= 4096 THEN pg_catalog.encode(pg_catalog.convert_to(d.daticurules, 'UTF8'), 'hex') ELSE NULL END ELSE NULL END AS rules_hex,
  CASE WHEN pg_catalog.octet_length(d.datcollversion) <= 4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(d.datcollversion, 'UTF8')) <= 4096 THEN pg_catalog.encode(pg_catalog.convert_to(d.datcollversion, 'UTF8'), 'hex') ELSE NULL END ELSE NULL END AS version_hex,
  t.spcname::text AS tablespace, d.datistemplate AS is_template,
  d.datallowconn AS allow_connections, d.datconnlimit::bigint AS connection_limit,
  (d.datacl IS NULL) AS acl_default,
  (pg_catalog.cardinality(d.datacl) = 0) AS acl_empty,
  pg_catalog.has_database_privilege('aervium_runtime', d.oid, 'CONNECT') AS runtime_connect,
  pg_catalog.has_database_privilege('aervium_migrator', d.oid, 'CONNECT') AS migrator_connect,
  pg_catalog.has_database_privilege('aervium_runtime', d.oid, 'CREATE,TEMPORARY') AS runtime_create_temp,
  pg_catalog.has_database_privilege('aervium_migrator', d.oid, 'CREATE,TEMPORARY') AS migrator_create_temp
FROM pg_catalog.pg_database AS d
LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = d.datdba
LEFT JOIN pg_catalog.pg_tablespace AS t ON t.oid = d.dattablespace
WHERE d.datname = pg_catalog.current_database()
LIMIT 2;
