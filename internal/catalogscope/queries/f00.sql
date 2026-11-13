SELECT n.nspname::text AS schema, p.proname::text AS name,
  owner.rolname::text AS owner, language.lanname::text AS language,
  p.prokind::text AS kind, p.prosecdef AS security_definer,
  p.proisstrict AS strict, p.proleakproof AS leakproof,
  p.proretset AS returns_set, p.provolatile::text AS volatility,
  p.proparallel::text AS parallel, p.procost::text AS cost,
  p.prorows::text AS rows, p.pronargs::bigint AS input_count,
  pg_catalog.array_ndims(p.proargtypes)::bigint AS input_dimensions,
  pg_catalog.array_lower(p.proargtypes, 1)::bigint AS input_lower,
  pg_catalog.array_length(p.proargtypes, 1)::bigint AS input_length,
  pg_catalog.array_ndims(p.proallargtypes)::bigint AS all_dimensions,
  pg_catalog.array_lower(p.proallargtypes, 1)::bigint AS all_lower,
  pg_catalog.array_length(p.proallargtypes, 1)::bigint AS all_length,
  pg_catalog.array_ndims(p.proargmodes)::bigint AS modes_dimensions,
  pg_catalog.array_lower(p.proargmodes, 1)::bigint AS modes_lower,
  pg_catalog.array_length(p.proargmodes, 1)::bigint AS modes_length,
  pg_catalog.array_ndims(p.proargnames)::bigint AS names_dimensions,
  pg_catalog.array_lower(p.proargnames, 1)::bigint AS names_lower,
  pg_catalog.array_length(p.proargnames, 1)::bigint AS names_length,
  rt_ns.nspname::text AS result_schema, rt.typname::text AS result_name,
  (p.provariadic = 0) AS variadic_absent,
  vt_ns.nspname::text AS variadic_schema, vt.typname::text AS variadic_name,
  (p.prosupport = 0) AS support_absent,
  sp_ns.nspname::text AS support_schema, sp.proname::text AS support_name,
  (p.protrftypes IS NULL) AS transforms_absent,
  p.pronargdefaults::bigint AS default_count,
  (p.proargdefaults IS NULL) AS defaults_absent,
  (p.prosqlbody IS NULL) AS parsed_body_absent,
  (p.probin IS NULL) AS binary_absent,
  CASE WHEN pg_catalog.octet_length(p.prosrc) <= 4096 THEN
    pg_catalog.octet_length(pg_catalog.convert_to(p.prosrc, 'UTF8')) <= 4096
    ELSE false END AS body_within_limit,
  CASE WHEN pg_catalog.octet_length(p.prosrc) <= 4096 THEN
    CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(p.prosrc, 'UTF8')) <= 4096
      THEN pg_catalog.encode(pg_catalog.convert_to(p.prosrc, 'UTF8'), 'hex') ELSE NULL END
    ELSE NULL END AS body_hex,
  pg_catalog.array_ndims(p.proconfig)::bigint AS config_dimensions,
  pg_catalog.array_lower(p.proconfig, 1)::bigint AS config_lower,
  pg_catalog.array_length(p.proconfig, 1)::bigint AS config_length,
  CASE WHEN pg_catalog.octet_length(p.proconfig[1]) <= 256
    THEN p.proconfig[1] ELSE NULL END AS config0,
  (p.proacl IS NULL) AS acl_default,
  CASE WHEN p.proacl IS NULL THEN NULL ELSE pg_catalog.cardinality(p.proacl) = 0 END AS acl_empty,
  pg_catalog.has_function_privilege('aervium_runtime', p.oid, 'EXECUTE') AS runtime_execute,
  pg_catalog.has_function_privilege('aervium_runtime', p.oid, 'EXECUTE WITH GRANT OPTION') AS runtime_grant,
  pg_catalog.has_function_privilege('aervium_migrator', p.oid, 'EXECUTE') AS migrator_execute,
  pg_catalog.has_function_privilege('aervium_migrator', p.oid, 'EXECUTE WITH GRANT OPTION') AS migrator_grant
FROM pg_catalog.pg_proc AS p
LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
LEFT JOIN pg_catalog.pg_roles AS owner ON owner.oid = p.proowner
LEFT JOIN pg_catalog.pg_language AS language ON language.oid = p.prolang
LEFT JOIN pg_catalog.pg_type AS rt ON rt.oid = p.prorettype
LEFT JOIN pg_catalog.pg_namespace AS rt_ns ON rt_ns.oid = rt.typnamespace
LEFT JOIN pg_catalog.pg_type AS vt ON vt.oid = p.provariadic
LEFT JOIN pg_catalog.pg_namespace AS vt_ns ON vt_ns.oid = vt.typnamespace
LEFT JOIN pg_catalog.pg_proc AS sp ON sp.oid = p.prosupport
LEFT JOIN pg_catalog.pg_namespace AS sp_ns ON sp_ns.oid = sp.pronamespace
WHERE pg_catalog.left(n.nspname, 8) = 'aervium_'
   OR pg_catalog.left(p.proname, 8) = 'aervium_'
   OR owner.rolname IN ('aervium_runtime', 'aervium_migrator',
      'aervium_storage_owner', 'aervium_bookkeeping_executor')
LIMIT 3;
