SELECT true AS forbidden FROM pg_catalog.pg_shdepend d JOIN pg_catalog.pg_roles r ON r.oid=d.refobjid
WHERE d.refclassid='pg_catalog.pg_authid'::pg_catalog.regclass AND r.rolname IN ('aervium_runtime','aervium_migrator','aervium_storage_owner','aervium_bookkeeping_executor')
AND d.deptype IN ('a','i','r')
AND NOT (d.dbid IN (0,(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())) AND (
 d.classid='pg_catalog.pg_class'::pg_catalog.regclass AND EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.oid=d.objid AND n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind='r' AND (d.objsubid=0 OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum=d.objsubid AND a.attnum>0 AND NOT a.attisdropped)))
 OR d.objsubid=0 AND (
 d.classid='pg_catalog.pg_namespace'::pg_catalog.regclass AND EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.oid=d.objid AND (n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') OR n.nspname='public'))
 OR d.classid='pg_catalog.pg_database'::pg_catalog.regclass AND d.objid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
 OR d.classid='pg_catalog.pg_type'::pg_catalog.regclass AND EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_type t ON t.oid=c.reltype WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND d.objid IN (t.oid,t.typarray))
 OR d.classid='pg_catalog.pg_proc'::pg_catalog.regclass AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE p.oid=d.objid AND n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest'))
 OR d.classid='pg_catalog.pg_default_acl'::pg_catalog.regclass))) LIMIT 1;
