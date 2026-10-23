-- Denial-only: no out-of-scope name, object address or private value is returned.
WITH protected AS (
  SELECT oid FROM pg_catalog.pg_roles WHERE rolname IN
    ('aervium_storage_owner', 'aervium_bookkeeping_executor', 'aervium_runtime', 'aervium_migrator')
), app AS (
  SELECT oid FROM pg_catalog.pg_namespace WHERE nspname IN
    ('aervium_audit', 'aervium_bookkeeping', 'aervium_endpoint', 'aervium_identity', 'aervium_manifest')
), toast AS (
  SELECT c.reltoastrelid AS oid FROM pg_catalog.pg_class AS c
  WHERE c.relnamespace IN (SELECT oid FROM app) AND c.relkind = 'r' AND c.reltoastrelid <> 0
), owned AS (
  SELECT d.classid, d.objid FROM pg_catalog.pg_shdepend AS d
  WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass
    AND d.refobjid IN (SELECT oid FROM protected) AND d.deptype = 'o'
    AND (d.dbid = 0 OR d.dbid = (SELECT oid FROM pg_catalog.pg_database
      WHERE datname = pg_catalog.current_database()))
), forbidden_owner AS (
  SELECT 1 FROM owned AS d
  WHERE NOT (
    (d.classid = 'pg_catalog.pg_namespace'::pg_catalog.regclass AND d.objid IN (SELECT oid FROM app))
    OR (d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_class AS c WHERE c.oid = d.objid AND
      (c.relnamespace IN (SELECT oid FROM app)
       OR (c.relnamespace = 'pg_toast'::pg_catalog.regnamespace AND
         ((c.relkind = 't' AND c.oid IN (SELECT oid FROM toast)) OR
          (c.relkind = 'i' AND EXISTS (SELECT 1 FROM pg_catalog.pg_index AS i
             WHERE i.indexrelid = c.oid AND i.indrelid IN (SELECT oid FROM toast))))))))
    OR (d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc AS p WHERE p.oid = d.objid AND p.pronamespace IN (SELECT oid FROM app)))
    OR (d.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_type AS t WHERE t.oid = d.objid AND t.typnamespace IN (SELECT oid FROM app)))
    OR (d.classid = 'pg_catalog.pg_default_acl'::pg_catalog.regclass AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_default_acl AS a WHERE a.oid = d.objid AND
        (a.defaclnamespace = 0 OR a.defaclnamespace IN (SELECT oid FROM app))
        AND a.defaclrole IN (SELECT oid FROM pg_catalog.pg_roles
          WHERE rolname IN ('aervium_storage_owner', 'aervium_bookkeeping_executor'))))
  )
), reserved AS (
  SELECT c.relnamespace AS namespace FROM pg_catalog.pg_class AS c WHERE pg_catalog.starts_with(c.relname::text, 'aervium_')
  UNION ALL SELECT p.pronamespace FROM pg_catalog.pg_proc AS p WHERE pg_catalog.starts_with(p.proname::text, 'aervium_')
  UNION ALL SELECT t.typnamespace FROM pg_catalog.pg_type AS t WHERE pg_catalog.starts_with(t.typname::text, 'aervium_')
  UNION ALL SELECT o.oprnamespace FROM pg_catalog.pg_operator AS o WHERE pg_catalog.starts_with(o.oprname::text, 'aervium_')
  UNION ALL SELECT o.opcnamespace FROM pg_catalog.pg_opclass AS o WHERE pg_catalog.starts_with(o.opcname::text, 'aervium_')
  UNION ALL SELECT o.opfnamespace FROM pg_catalog.pg_opfamily AS o WHERE pg_catalog.starts_with(o.opfname::text, 'aervium_')
  UNION ALL SELECT c.collnamespace FROM pg_catalog.pg_collation AS c WHERE pg_catalog.starts_with(c.collname::text, 'aervium_')
  UNION ALL SELECT c.connamespace FROM pg_catalog.pg_conversion AS c WHERE pg_catalog.starts_with(c.conname::text, 'aervium_')
  UNION ALL SELECT e.extnamespace FROM pg_catalog.pg_extension AS e WHERE pg_catalog.starts_with(e.extname::text, 'aervium_')
), forbidden_reserved AS (
  SELECT 1 FROM reserved AS r WHERE r.namespace NOT IN (SELECT oid FROM app)
  UNION ALL SELECT 1 FROM pg_catalog.pg_language AS l WHERE pg_catalog.starts_with(l.lanname::text, 'aervium_')
  UNION ALL SELECT 1 FROM pg_catalog.pg_event_trigger AS e WHERE pg_catalog.starts_with(e.evtname::text, 'aervium_')
  UNION ALL SELECT 1 FROM pg_catalog.pg_foreign_data_wrapper AS f WHERE pg_catalog.starts_with(f.fdwname::text, 'aervium_')
  UNION ALL SELECT 1 FROM pg_catalog.pg_foreign_server AS f WHERE pg_catalog.starts_with(f.srvname::text, 'aervium_')
  UNION ALL SELECT 1 FROM pg_catalog.pg_tablespace AS t WHERE pg_catalog.starts_with(t.spcname::text, 'aervium_')
)
SELECT true AS forbidden FROM forbidden_owner
UNION ALL SELECT true AS forbidden FROM forbidden_reserved
LIMIT 1;
