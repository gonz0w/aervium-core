WITH objects AS (
  SELECT 'database'::text AS kind, 'target_database'::text AS name,
    d.datacl AS acl, d.datdba AS owner
  FROM pg_catalog.pg_database AS d WHERE d.datname = pg_catalog.current_database()
  UNION ALL
  SELECT 'schema'::text, n.nspname::text, n.nspacl, n.nspowner
  FROM pg_catalog.pg_namespace AS n
  WHERE n.nspname IN ('public', 'aervium_audit', 'aervium_bookkeeping',
    'aervium_endpoint', 'aervium_identity', 'aervium_manifest')
)
SELECT o.kind, o.name, grantor.rolname::text AS grantor,
  (a.grantee = 0) AS is_public, grantee.rolname::text AS grantee,
  a.privilege_type AS privilege, a.is_grantable AS grantable
FROM objects AS o
CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(o.acl,
  pg_catalog.acldefault(CASE WHEN o.kind = 'database' THEN 'd'::"char" ELSE 'n'::"char" END, o.owner))) AS a
LEFT JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = a.grantor
LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = a.grantee
LIMIT 29;
