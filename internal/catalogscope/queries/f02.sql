SELECT n.nspname::text AS schema, p.proname::text AS function,
  grantor.rolname::text AS grantor, (a.grantee = 0) AS is_public,
  grantee.rolname::text AS grantee, a.privilege_type AS privilege,
  a.is_grantable AS grantable
FROM pg_catalog.pg_proc AS p
LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
LEFT JOIN pg_catalog.pg_roles AS owner ON owner.oid = p.proowner
CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl,
  pg_catalog.acldefault('f'::"char", p.proowner))) AS a
LEFT JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = a.grantor
LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = a.grantee
WHERE pg_catalog.left(n.nspname, 8) = 'aervium_'
   OR pg_catalog.left(p.proname, 8) = 'aervium_'
   OR owner.rolname IN ('aervium_runtime', 'aervium_migrator',
      'aervium_storage_owner', 'aervium_bookkeeping_executor')
LIMIT 7;
