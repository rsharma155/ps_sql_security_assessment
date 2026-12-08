/* SQL_Security_Assessment - Database role membership (per database) */
SELECT
    DB_NAME() AS DatabaseName,
    r.name AS RoleName,
    m.name AS MemberName,
    m.type_desc AS MemberType,
    CASE
        WHEN r.name IN ('db_owner', 'db_securityadmin', 'db_accessadmin') THEN 'High'
        WHEN r.name IN ('db_ddladmin', 'db_backupoperator', 'db_datawriter') THEN 'Medium'
        ELSE 'Low'
    END AS PrivilegeTier
FROM sys.database_role_members rm
INNER JOIN sys.database_principals r ON rm.role_principal_id = r.principal_id
INNER JOIN sys.database_principals m ON rm.member_principal_id = m.principal_id
ORDER BY
    CASE
        WHEN r.name = 'db_owner' THEN 0
        WHEN r.name = 'db_securityadmin' THEN 1
        WHEN r.name = 'db_accessadmin' THEN 2
        ELSE 3
    END,
    r.name,
    m.name;
