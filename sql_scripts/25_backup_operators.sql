/* SQL_Security_Assessment - Backup permission grants + recent backup actors (run in msdb) */
SELECT
    'ServerPermission' AS SourceType,
    pe.state_desc AS PermissionState,
    pe.permission_name AS PermissionName,
    pr.name AS PrincipalName,
    pr.type_desc AS PrincipalType,
    CASE WHEN IS_SRVROLEMEMBER('sysadmin', pr.name) = 1 THEN 1 ELSE 0 END AS IsSysadmin,
    CAST(NULL AS nvarchar(128)) AS DatabaseName,
    CAST(NULL AS datetime) AS LastBackupFinish,
    CASE WHEN IS_SRVROLEMEMBER('sysadmin', pr.name) = 1 THEN 'Review' ELSE 'Info' END AS HardeningHint
FROM master.sys.server_permissions pe
INNER JOIN master.sys.server_principals pr ON pe.grantee_principal_id = pr.principal_id
WHERE pe.permission_name IN (N'BACKUP DATABASE', N'BACKUP LOG')
  AND pe.state IN ('G', 'W')
  AND pr.name NOT LIKE N'##%'

UNION ALL

SELECT
    'RecentBackupActor' AS SourceType,
    N'HISTORY' AS PermissionState,
    N'backupset.user_name' AS PermissionName,
    bs.user_name AS PrincipalName,
    N'BACKUP_HISTORY' AS PrincipalType,
    CASE
        WHEN EXISTS (
            SELECT 1
            FROM master.sys.server_principals sp
            WHERE sp.name = bs.user_name
              AND IS_SRVROLEMEMBER('sysadmin', sp.name) = 1
        ) THEN 1
        ELSE 0
    END AS IsSysadmin,
    bs.database_name AS DatabaseName,
    MAX(bs.backup_finish_date) AS LastBackupFinish,
    CASE
        WHEN EXISTS (
            SELECT 1
            FROM master.sys.server_principals sp
            WHERE sp.name = bs.user_name
              AND IS_SRVROLEMEMBER('sysadmin', sp.name) = 1
        ) THEN 'Review'
        ELSE 'Info'
    END AS HardeningHint
FROM msdb.dbo.backupset bs
WHERE bs.backup_finish_date >= DATEADD(day, -30, GETDATE())
  AND bs.type IN ('D', 'I', 'L')
  AND bs.user_name IS NOT NULL
GROUP BY bs.user_name, bs.database_name

ORDER BY SourceType, PrincipalName, DatabaseName;
