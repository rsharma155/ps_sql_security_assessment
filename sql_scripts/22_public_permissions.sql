/* SQL_Security_Assessment - non-default public role grants on user securables (per database) */
SELECT
    DB_NAME() AS DatabaseName,
    pe.state_desc AS PermissionState,
    pe.permission_name AS PermissionName,
    pe.class_desc AS ClassDesc,
    CASE pe.class
        WHEN 0 THEN DB_NAME()
        WHEN 1 THEN CONCAT(OBJECT_SCHEMA_NAME(pe.major_id), N'.', OBJECT_NAME(pe.major_id))
        WHEN 3 THEN SCHEMA_NAME(pe.major_id)
        ELSE CAST(pe.major_id AS nvarchar(64))
    END AS SecurableName,
    pr.name AS GranteeName
FROM sys.database_permissions pe
INNER JOIN sys.database_principals pr ON pe.grantee_principal_id = pr.principal_id
WHERE pr.name = N'public'
  AND pe.state IN ('G', 'W')
  AND pe.class_desc <> N'DATABASE'
  AND (
        pe.class <> 1
        OR (
            OBJECTPROPERTYEX(pe.major_id, 'IsMSShipped') = 0
            AND OBJECT_SCHEMA_NAME(pe.major_id) NOT IN (N'sys', N'INFORMATION_SCHEMA')
        )
      )
ORDER BY ClassDesc, PermissionName, SecurableName;
