WITH relations AS (SELECT c.*,n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest') AND c.relkind='r'), selected AS (
 SELECT 'row'::text kind,c.relname::text name,t.* FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype
 UNION ALL SELECT 'array',c.relname::text,a.* FROM relations c JOIN pg_catalog.pg_type t ON t.oid=c.reltype JOIN pg_catalog.pg_type a ON a.oid=t.typarray
 UNION ALL SELECT 'unknown',t.typname::text,t.* FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
 WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest')
 AND NOT EXISTS (SELECT 1 FROM relations c JOIN pg_catalog.pg_type r ON r.oid=c.reltype WHERE t.oid IN (r.oid,r.typarray))
 UNION ALL SELECT 'builtin',t.typname::text,t.* FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='pg_catalog' AND t.typname IN ('bool','int2','int4','int8','bytea','text','record','oid')
)
SELECT t.kind,t.name,n.nspname::text AS schema,o.rolname::text AS owner,
 t.typtype::text AS type_kind,t.typcategory::text AS category,t.typispreferred AS preferred,t.typisdefined AS defined,
 t.typlen::bigint AS length,t.typbyval AS by_value,t.typalign::text AS alignment,t.typstorage::text AS storage,t.typdelim::text AS delimiter,
 t.typnotnull AS not_null,t.typtypmod::bigint AS type_modifier,t.typndims::bigint AS dimensions,
 (t.typbasetype=0) AS base_absent,bn.nspname::text AS base_schema,b.typname::text AS base_name,
 (t.typrelid=0) AS relation_absent,rn.nspname::text AS relation_schema,r.relname::text AS relation_name,
 (t.typelem=0) AS element_absent,en.nspname::text AS element_schema,
 CASE WHEN e.typrelid<>0 THEN er.relname ELSE e.typname END::text AS element_name,
 (t.typarray=0) AS array_absent,an.nspname::text AS array_schema,
 CASE WHEN a.typelem=t.oid THEN t.name ELSE a.typname END::text AS array_name,
 (t.typcollation=0) AS collation_absent,cn.nspname::text AS collation_schema,co.collname::text AS collation,
 (t.typdefault IS NULL) AS default_absent,(t.typdefaultbin IS NULL) AS parsed_default_absent,
 (t.typacl IS NULL) AS acl_default,CASE WHEN t.typacl IS NULL THEN NULL ELSE pg_catalog.cardinality(t.typacl)=0 END AS acl_empty
FROM selected t LEFT JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
LEFT JOIN pg_catalog.pg_roles o ON o.oid=t.typowner
LEFT JOIN pg_catalog.pg_type b ON b.oid=t.typbasetype LEFT JOIN pg_catalog.pg_namespace bn ON bn.oid=b.typnamespace
LEFT JOIN pg_catalog.pg_class r ON r.oid=t.typrelid LEFT JOIN pg_catalog.pg_namespace rn ON rn.oid=r.relnamespace
LEFT JOIN pg_catalog.pg_type e ON e.oid=t.typelem LEFT JOIN pg_catalog.pg_namespace en ON en.oid=e.typnamespace LEFT JOIN pg_catalog.pg_class er ON er.oid=e.typrelid
LEFT JOIN pg_catalog.pg_type a ON a.oid=t.typarray LEFT JOIN pg_catalog.pg_namespace an ON an.oid=a.typnamespace
LEFT JOIN pg_catalog.pg_collation co ON co.oid=t.typcollation LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid=co.collnamespace
LIMIT 45;
