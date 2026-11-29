SELECT n.nspname::text AS schema,
 c.collname::text AS name,
 o.rolname::text AS owner,
 c.collprovider::text AS provider,
 c.collisdeterministic AS deterministic,
 c.collencoding::bigint AS encoding,
 CASE WHEN pg_catalog.octet_length(c.collcollate)<=4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(c.collcollate,'UTF8'))<=4096 THEN pg_catalog.encode(pg_catalog.convert_to(c.collcollate,'UTF8'),'hex') ELSE NULL END ELSE NULL END AS collcollate_hex,
 (c.collcollate IS NULL) AS collcollate_absent,
 CASE WHEN pg_catalog.octet_length(c.collctype)<=4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(c.collctype,'UTF8'))<=4096 THEN pg_catalog.encode(pg_catalog.convert_to(c.collctype,'UTF8'),'hex') ELSE NULL END ELSE NULL END AS collctype_hex,
 (c.collctype IS NULL) AS collctype_absent,
 CASE WHEN pg_catalog.octet_length(c.colllocale)<=4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(c.colllocale,'UTF8'))<=4096 THEN pg_catalog.encode(pg_catalog.convert_to(c.colllocale,'UTF8'),'hex') ELSE NULL END ELSE NULL END AS colllocale_hex,
 (c.colllocale IS NULL) AS colllocale_absent,
 CASE WHEN pg_catalog.octet_length(c.collicurules)<=4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(c.collicurules,'UTF8'))<=4096 THEN pg_catalog.encode(pg_catalog.convert_to(c.collicurules,'UTF8'),'hex') ELSE NULL END ELSE NULL END AS collicurules_hex,
 (c.collicurules IS NULL) AS collicurules_absent,
 CASE WHEN pg_catalog.octet_length(c.collversion)<=4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(c.collversion,'UTF8'))<=4096 THEN pg_catalog.encode(pg_catalog.convert_to(c.collversion,'UTF8'),'hex') ELSE NULL END ELSE NULL END AS collversion_hex,
 (c.collversion IS NULL) AS collversion_absent,
 CASE WHEN pg_catalog.octet_length(pg_catalog.pg_collation_actual_version(c.oid))<=4096 THEN CASE WHEN pg_catalog.octet_length(pg_catalog.convert_to(pg_catalog.pg_collation_actual_version(c.oid),'UTF8'))<=4096 THEN pg_catalog.encode(pg_catalog.convert_to(pg_catalog.pg_collation_actual_version(c.oid),'UTF8'),'hex') ELSE NULL END ELSE NULL END AS actual_version_hex,
 (pg_catalog.pg_collation_actual_version(c.oid) IS NULL) AS actual_version_absent
FROM pg_catalog.pg_collation c JOIN pg_catalog.pg_namespace n ON n.oid=c.collnamespace LEFT JOIN pg_catalog.pg_roles o ON o.oid=c.collowner
WHERE (n.nspname='pg_catalog' AND c.collname IN ('C','default') AND c.collencoding IN (-1,pg_catalog.pg_char_to_encoding(pg_catalog.getdatabaseencoding()))) OR n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint','aervium_identity','aervium_manifest')
LIMIT 3;
