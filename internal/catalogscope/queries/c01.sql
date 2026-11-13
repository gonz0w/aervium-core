SELECT n.nspname::text AS schema, c.relname::text AS relation,
  a.attnum::bigint AS ordinal, a.attname::text AS name,
  tn.nspname::text AS type_schema, t.typname::text AS type,
  a.atttypmod::bigint AS type_modifier, a.attndims::bigint AS dimensions,
  a.attnotnull AS not_null, a.attisdropped AS dropped,
  a.attislocal AS is_local, a.attinhcount::bigint AS inheritance_count,
  a.atthasdef AS has_default, a.atthasmissing AS has_missing,
  (a.attmissingval IS NULL) AS no_missing_payload,
  (a.attidentity = ''::"char") AS no_identity,
  (a.attgenerated = ''::"char") AS no_generated,
  a.attstorage::text AS storage, (a.attcompression = ''::"char") AS default_compression,
  (a.attoptions IS NULL) AS no_options, (a.attfdwoptions IS NULL) AS no_fdw_options,
  (a.attcollation = 0) AS collation_absent,
  cn.nspname::text AS collation_schema, co.collname::text AS collation,
  (a.attacl IS NULL) AS acl_default, (pg_catalog.cardinality(a.attacl) = 0) AS acl_empty
FROM pg_catalog.pg_attribute AS a
LEFT JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_type AS t ON t.oid = a.atttypid
LEFT JOIN pg_catalog.pg_namespace AS tn ON tn.oid = t.typnamespace
LEFT JOIN pg_catalog.pg_collation AS co ON co.oid = a.attcollation
LEFT JOIN pg_catalog.pg_namespace AS cn ON cn.oid = co.collnamespace
WHERE n.nspname IN ('aervium_audit', 'aervium_bookkeeping', 'aervium_endpoint',
  'aervium_identity', 'aervium_manifest') AND c.relkind <> 'i' AND a.attnum > 0
LIMIT 157;
