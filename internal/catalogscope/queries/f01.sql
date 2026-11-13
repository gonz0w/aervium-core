SELECT n.nspname::text AS schema, p.proname::text AS function,
  a.position::bigint AS position, t_ns.nspname::text AS type_schema,
  t.typname::text AS type_name, p.proargmodes[a.position]::text AS mode,
  p.proargnames[a.position] AS name,
  input_ns.nspname::text AS input_schema, input_type.typname::text AS input_name
FROM pg_catalog.pg_proc AS p
LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
LEFT JOIN pg_catalog.pg_roles AS owner ON owner.oid = p.proowner
CROSS JOIN LATERAL pg_catalog.unnest(p.proallargtypes) WITH ORDINALITY AS a(type_oid, position)
LEFT JOIN pg_catalog.pg_type AS t ON t.oid = a.type_oid
LEFT JOIN pg_catalog.pg_namespace AS t_ns ON t_ns.oid = t.typnamespace
LEFT JOIN pg_catalog.pg_type AS input_type ON input_type.oid =
  CASE WHEN a.position <= p.pronargs THEN p.proargtypes[a.position - 1] ELSE 0 END
LEFT JOIN pg_catalog.pg_namespace AS input_ns ON input_ns.oid = input_type.typnamespace
WHERE pg_catalog.left(n.nspname, 8) = 'aervium_'
   OR pg_catalog.left(p.proname, 8) = 'aervium_'
   OR owner.rolname IN ('aervium_runtime', 'aervium_migrator',
      'aervium_storage_owner', 'aervium_bookkeeping_executor')
LIMIT 16;
