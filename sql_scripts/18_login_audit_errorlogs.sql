/* SQL_Security_Assessment - Login audit level + error log retention (best-effort) */
SELECT
    'LoginAuditLevel' AS SettingType,
    CAST(r.value_data AS int) AS SettingValue,
    CASE CAST(r.value_data AS int)
        WHEN 0 THEN 'None'
        WHEN 1 THEN 'Successful logins only'
        WHEN 2 THEN 'Failed logins only'
        WHEN 3 THEN 'Both failed and successful logins'
        ELSE 'Unknown'
    END AS SettingDesc,
    CASE
        WHEN CAST(r.value_data AS int) = 3 THEN 'OK'
        WHEN CAST(r.value_data AS int) = 2 THEN 'Partial'
        ELSE 'Review'
    END AS HardeningHint,
    r.registry_key AS SourceKey,
    r.value_name AS SourceValueName
FROM sys.dm_server_registry r
WHERE r.value_name = N'AuditLevel'
  AND (
        r.registry_key LIKE N'%MSSQLServer'
        OR r.registry_key LIKE N'%MSSQLServer\'
      )

UNION ALL

SELECT
    'NumErrorLogs' AS SettingType,
    CAST(r.value_data AS int) AS SettingValue,
    CONCAT(N'Error log file count configured = ', CAST(r.value_data AS nvarchar(16))) AS SettingDesc,
    CASE
        WHEN CAST(r.value_data AS int) >= 12 THEN 'OK'
        ELSE 'Review'
    END AS HardeningHint,
    r.registry_key AS SourceKey,
    r.value_name AS SourceValueName
FROM sys.dm_server_registry r
WHERE r.value_name = N'NumErrorLogs'
  AND (
        r.registry_key LIKE N'%MSSQLServer'
        OR r.registry_key LIKE N'%MSSQLServer\'
      );
