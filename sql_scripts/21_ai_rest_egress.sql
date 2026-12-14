/* SQL_Security_Assessment - SQL 2025 AI/REST egress permissions (CIS 3.15) + external models
   Version-safe: sys.database_principals.is_disabled is not present on older engines.
*/
SET NOCOUNT ON;

IF OBJECT_ID('tempdb..#AiRestEgress') IS NOT NULL DROP TABLE #AiRestEgress;
CREATE TABLE #AiRestEgress (
    ObjectType nvarchar(64) NOT NULL,
    PermissionState nvarchar(60) NULL,
    PermissionName nvarchar(128) NULL,
    ObjectName sysname NULL,
    SchemaName nvarchar(128) NULL,
    GranteeName sysname NULL,
    GranteeType nvarchar(60) NULL,
    GranteeIsDisabled bit NULL,
    EndpointUri nvarchar(512) NULL,
    IdentityType nvarchar(128) NULL,
    HardeningHint nvarchar(32) NULL
);

DECLARE @HasDbPrincipalDisabled bit =
    CASE WHEN COL_LENGTH('sys.database_principals', 'is_disabled') IS NOT NULL THEN 1 ELSE 0 END;

IF @HasDbPrincipalDisabled = 1
BEGIN
    EXEC(N'
        INSERT INTO #AiRestEgress (
            ObjectType, PermissionState, PermissionName, ObjectName, SchemaName,
            GranteeName, GranteeType, GranteeIsDisabled, EndpointUri, IdentityType, HardeningHint
        )
        SELECT
            N''RestEndpointPermission'',
            pe.state_desc,
            pe.permission_name,
            o.name,
            SCHEMA_NAME(o.schema_id),
            pr.name,
            pr.type_desc,
            pr.is_disabled,
            NULL,
            NULL,
            N''Review''
        FROM sys.database_permissions pe
        INNER JOIN sys.database_principals pr ON pe.grantee_principal_id = pr.principal_id
        INNER JOIN sys.objects o ON pe.major_id = o.object_id
        WHERE pe.class = 1
          AND o.name = N''sp_invoke_external_rest_endpoint''
          AND pe.permission_name IN (N''EXECUTE'', N''ALL'')
          AND pe.state IN (''G'', ''W'');
    ');
END
ELSE
BEGIN
    INSERT INTO #AiRestEgress (
        ObjectType, PermissionState, PermissionName, ObjectName, SchemaName,
        GranteeName, GranteeType, GranteeIsDisabled, EndpointUri, IdentityType, HardeningHint
    )
    SELECT
        N'RestEndpointPermission',
        pe.state_desc,
        pe.permission_name,
        o.name,
        SCHEMA_NAME(o.schema_id),
        pr.name,
        pr.type_desc,
        CAST(0 AS bit),
        NULL,
        NULL,
        N'Review'
    FROM sys.database_permissions pe
    INNER JOIN sys.database_principals pr ON pe.grantee_principal_id = pr.principal_id
    INNER JOIN sys.objects o ON pe.major_id = o.object_id
    WHERE pe.class = 1
      AND o.name = N'sp_invoke_external_rest_endpoint'
      AND pe.permission_name IN (N'EXECUTE', N'ALL')
      AND pe.state IN ('G', 'W');
END

INSERT INTO #AiRestEgress (
    ObjectType, PermissionState, PermissionName, ObjectName, SchemaName,
    GranteeName, GranteeType, GranteeIsDisabled, EndpointUri, IdentityType, HardeningHint
)
SELECT
    N'ServerExternalEndpoint',
    pe.state_desc,
    pe.permission_name,
    N'EXECUTE ANY EXTERNAL ENDPOINT',
    N'server',
    pr.name,
    pr.type_desc,
    pr.is_disabled, -- present on sys.server_principals for supported engines
    NULL,
    NULL,
    N'Review'
FROM sys.server_permissions pe
INNER JOIN sys.server_principals pr ON pe.grantee_principal_id = pr.principal_id
WHERE pe.permission_name = N'EXECUTE ANY EXTERNAL ENDPOINT'
  AND pe.state IN ('G', 'W')
  AND pr.name NOT LIKE N'##%';

IF OBJECT_ID(N'sys.external_models', N'V') IS NOT NULL
BEGIN
    EXEC(N'
        INSERT INTO #AiRestEgress (
            ObjectType, PermissionState, PermissionName, ObjectName, SchemaName,
            GranteeName, GranteeType, GranteeIsDisabled, EndpointUri, IdentityType, HardeningHint
        )
        SELECT
            N''ExternalModel'',
            N''N/A'',
            N''CREATE EXTERNAL MODEL'',
            em.name,
            ISNULL(em.location, N''''),
            ISNULL(sp.name, N''(unknown)''),
            N''EXTERNAL_MODEL'',
            0,
            em.location,
            CAST(em.credential_id AS nvarchar(128)),
            CASE
                WHEN em.location LIKE N''https://%'' THEN N''OK''
                WHEN em.location LIKE N''http://%'' THEN N''Review''
                ELSE N''Info''
            END
        FROM sys.external_models em
        LEFT JOIN sys.server_principals sp ON em.principal_id = sp.principal_id;
    ');
END

SELECT
    ObjectType,
    PermissionState,
    PermissionName,
    ObjectName,
    SchemaName,
    GranteeName,
    GranteeType,
    GranteeIsDisabled,
    EndpointUri,
    IdentityType,
    HardeningHint
FROM #AiRestEgress
ORDER BY ObjectType, ObjectName, GranteeName;

DROP TABLE #AiRestEgress;
