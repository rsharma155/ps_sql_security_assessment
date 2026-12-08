/* SQL_Security_Assessment - Explicit server-level permissions */
SELECT
    pe.state_desc AS PermissionState,
    pe.permission_name AS PermissionName,
    pe.class_desc AS ClassDesc,
    ISNULL(ep.name, ISNULL(sp2.name, CAST(pe.major_id AS nvarchar(64)))) AS SecurableName,
    pr.name AS GranteeName,
    pr.type_desc AS GranteeType,
    pr.is_disabled AS GranteeIsDisabled,
    grantor.name AS GrantorName
FROM sys.server_permissions pe
INNER JOIN sys.server_principals pr ON pe.grantee_principal_id = pr.principal_id
LEFT JOIN sys.server_principals grantor ON pe.grantor_principal_id = grantor.principal_id
LEFT JOIN sys.endpoints ep ON pe.class = 105 AND pe.major_id = ep.endpoint_id
LEFT JOIN sys.server_principals sp2 ON pe.class IN (101, 100) AND pe.major_id = sp2.principal_id
WHERE pr.name NOT LIKE '##%'
  AND pe.permission_name NOT IN ('CONNECT SQL')
ORDER BY
    CASE pe.state_desc WHEN 'GRANT_WITH_GRANT_OPTION' THEN 0 WHEN 'GRANT' THEN 1 WHEN 'DENY' THEN 2 ELSE 3 END,
    PermissionName,
    GranteeName;
