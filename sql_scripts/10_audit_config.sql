/* SQL_Security_Assessment - Auditing configuration (best-effort) */
SELECT
    'ServerAudit' AS AuditObjectType,
    a.name AS AuditName,
    a.type_desc AS AuditType,
    a.on_failure_desc AS OnFailure,
    a.is_state_enabled AS IsEnabled,
    a.create_date AS CreateDate,
    a.modify_date AS ModifyDate,
    s.name AS SpecName,
    s.is_state_enabled AS SpecEnabled,
    CAST(NULL AS nvarchar(128)) AS AuditLevelDesc
FROM sys.server_audits a
LEFT JOIN sys.server_audit_specifications s ON a.audit_guid = s.audit_guid

UNION ALL

SELECT
    'DefaultTrace' AS AuditObjectType,
    'Default Trace' AS AuditName,
    'TRACE' AS AuditType,
    NULL AS OnFailure,
    CAST(c.value_in_use AS int) AS IsEnabled,
    NULL AS CreateDate,
    NULL AS ModifyDate,
    NULL AS SpecName,
    NULL AS SpecEnabled,
    CASE CAST(c.value_in_use AS int) WHEN 1 THEN 'Enabled' ELSE 'Disabled' END AS AuditLevelDesc
FROM sys.configurations c
WHERE c.name = 'default trace enabled'

UNION ALL

SELECT
    'C2AuditMode' AS AuditObjectType,
    'C2 Audit Mode' AS AuditName,
    'CONFIG' AS AuditType,
    NULL AS OnFailure,
    CAST(c.value_in_use AS int) AS IsEnabled,
    NULL AS CreateDate,
    NULL AS ModifyDate,
    NULL AS SpecName,
    NULL AS SpecEnabled,
    CASE CAST(c.value_in_use AS int) WHEN 1 THEN 'Enabled' ELSE 'Disabled' END AS AuditLevelDesc
FROM sys.configurations c
WHERE c.name = 'c2 audit mode';
