/* SQL_Security_Assessment - Database principals (per database) */
SELECT
    DB_NAME() AS DatabaseName,
    dp.name AS PrincipalName,
    dp.type_desc AS PrincipalType,
    dp.authentication_type_desc AS AuthenticationType,
    dp.create_date AS CreateDate,
    dp.default_schema_name AS DefaultSchema,
    CASE
        WHEN dp.name = 'guest' AND EXISTS (
            SELECT 1
            FROM sys.database_permissions p
            WHERE p.grantee_principal_id = dp.principal_id
              AND p.permission_name = 'CONNECT'
              AND p.state IN ('G', 'W')
        ) THEN 1
        ELSE 0
    END AS GuestHasConnect,
    CASE WHEN IS_ROLEMEMBER('db_owner', dp.name) = 1 THEN 1 ELSE 0 END AS IsDbOwner,
    CASE WHEN IS_ROLEMEMBER('db_securityadmin', dp.name) = 1 THEN 1 ELSE 0 END AS IsDbSecurityAdmin,
    CASE WHEN IS_ROLEMEMBER('db_accessadmin', dp.name) = 1 THEN 1 ELSE 0 END AS IsDbAccessAdmin,
    CASE WHEN IS_ROLEMEMBER('db_backupoperator', dp.name) = 1 THEN 1 ELSE 0 END AS IsDbBackupOperator,
    CASE WHEN IS_ROLEMEMBER('db_ddladmin', dp.name) = 1 THEN 1 ELSE 0 END AS IsDbDdlAdmin
FROM sys.database_principals dp
WHERE dp.type IN ('S', 'U', 'G', 'E', 'X', 'A')
  AND dp.name NOT IN ('INFORMATION_SCHEMA', 'sys')
ORDER BY IsDbOwner DESC, PrincipalType, PrincipalName;
