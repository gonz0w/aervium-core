SELECT n.nspname::text AS schema, p.proname::text AS name,
  r.rolname::text AS owner, p.prokind::text AS kind,
  p.pronargs::bigint AS argument_count,
  n0.nspname::text AS argument0_schema, t0.typname::text AS argument0_name,
  n1.nspname::text AS argument1_schema, t1.typname::text AS argument1_name,
  n2.nspname::text AS argument2_schema, t2.typname::text AS argument2_name,
  n3.nspname::text AS argument3_schema, t3.typname::text AS argument3_name
FROM pg_catalog.pg_proc AS p
LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = p.proowner
LEFT JOIN pg_catalog.pg_type AS t0 ON t0.oid = p.proargtypes[0]
LEFT JOIN pg_catalog.pg_namespace AS n0 ON n0.oid = t0.typnamespace
LEFT JOIN pg_catalog.pg_type AS t1 ON t1.oid = p.proargtypes[1]
LEFT JOIN pg_catalog.pg_namespace AS n1 ON n1.oid = t1.typnamespace
LEFT JOIN pg_catalog.pg_type AS t2 ON t2.oid = p.proargtypes[2]
LEFT JOIN pg_catalog.pg_namespace AS n2 ON n2.oid = t2.typnamespace
LEFT JOIN pg_catalog.pg_type AS t3 ON t3.oid = p.proargtypes[3]
LEFT JOIN pg_catalog.pg_namespace AS n3 ON n3.oid = t3.typnamespace
WHERE n.nspname IN ('aervium_audit', 'aervium_bookkeeping', 'aervium_endpoint',
  'aervium_identity', 'aervium_manifest')
LIMIT 3;
