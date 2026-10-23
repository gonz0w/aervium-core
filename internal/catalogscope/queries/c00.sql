SELECT n.nspname::text AS schema, c.relname::text AS name,
  r.rolname::text AS owner, c.relkind::text AS kind, c.relpersistence::text AS persistence,
  am.amname::text AS access_method, c.relnatts::bigint AS column_count,
  c.relchecks::bigint AS check_count, c.relhasindex AS has_index,
  c.relhasrules AS has_rules, c.relhastriggers AS has_triggers,
  c.relhassubclass AS has_subclass, c.relrowsecurity AS row_security,
  c.relforcerowsecurity AS force_row_security, c.relisshared AS is_shared,
  c.relispartition AS is_partition, c.relreplident::text AS replica_identity,
  (c.reloftype = 0) AS no_typed_table, (c.relrewrite = 0) AS no_rewrite,
  (c.relpartbound IS NULL) AS no_partition_bound, (c.reloptions IS NULL) AS no_options,
  (c.reltablespace = 0) AS default_tablespace,
  (c.relacl IS NULL) AS acl_default, (pg_catalog.cardinality(c.relacl) = 0) AS acl_empty,
  (rt.typrelid = c.oid AND rt.typtype = 'c' AND rt.typnamespace = c.relnamespace
    AND rt.typname = c.relname AND rt.typowner = c.relowner) AS row_type_linked,
  (at.typelem = rt.oid AND at.typnamespace = c.relnamespace AND at.typowner = c.relowner
    AND at.typtype = 'b' AND at.typcategory = 'A') AS array_type_linked,
  (c.reltoastrelid <> 0) AS toast_present,
  CASE WHEN c.reltoastrelid = 0 THEN NULL ELSE
    (tc.relkind = 't' AND tc.relnamespace = 'pg_toast'::pg_catalog.regnamespace
     AND tc.relowner = c.relowner AND tc.relpersistence = c.relpersistence
     AND (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM pg_catalog.pg_class AS parent
       WHERE parent.reltoastrelid = tc.oid LIMIT 2) AS parents) = 1) END AS toast_linked
FROM pg_catalog.pg_class AS c
LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
LEFT JOIN pg_catalog.pg_am AS am ON am.oid = c.relam
LEFT JOIN pg_catalog.pg_type AS rt ON rt.oid = c.reltype
LEFT JOIN pg_catalog.pg_type AS at ON at.oid = rt.typarray
LEFT JOIN pg_catalog.pg_class AS tc ON tc.oid = c.reltoastrelid
WHERE n.nspname IN ('aervium_audit', 'aervium_bookkeeping', 'aervium_endpoint',
  'aervium_identity', 'aervium_manifest') AND c.relkind <> 'i'
LIMIT 19;
