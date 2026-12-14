/* SQL_Security_Assessment - RLS / DDM / ledger inventory (per database, version-safe) */
SET NOCOUNT ON;

IF OBJECT_ID('tempdb..#DataProtection') IS NOT NULL DROP TABLE #DataProtection;
CREATE TABLE #DataProtection (
    DatabaseName nvarchar(128) NOT NULL,
    ControlType nvarchar(64) NOT NULL,
    ObjectName sysname NULL,
    SchemaName sysname NULL,
    IsEnabled bit NULL,
    CreateDate datetime NULL,
    ModifyDate datetime NULL,
    ExtraDetail nvarchar(512) NULL
);

INSERT INTO #DataProtection (DatabaseName, ControlType, ObjectName, SchemaName, IsEnabled, CreateDate, ModifyDate, ExtraDetail)
SELECT
    DB_NAME(),
    N'RowLevelSecurity',
    p.name,
    SCHEMA_NAME(p.schema_id),
    p.is_enabled,
    p.create_date,
    p.modify_date,
    NULL
FROM sys.security_policies p;

INSERT INTO #DataProtection (DatabaseName, ControlType, ObjectName, SchemaName, IsEnabled, CreateDate, ModifyDate, ExtraDetail)
SELECT
    DB_NAME(),
    N'DynamicDataMasking',
    c.name,
    OBJECT_SCHEMA_NAME(c.object_id),
    1,
    NULL,
    NULL,
    CONCAT(OBJECT_NAME(c.object_id), N'.', c.name, N' [', c.masking_function, N']')
FROM sys.masked_columns c
WHERE c.is_masked = 1;

IF COL_LENGTH(N'sys.tables', N'ledger_type') IS NOT NULL
BEGIN
    EXEC(N'
        INSERT INTO #DataProtection (DatabaseName, ControlType, ObjectName, SchemaName, IsEnabled, CreateDate, ModifyDate, ExtraDetail)
        SELECT
            DB_NAME(),
            N''LedgerTable'',
            t.name,
            SCHEMA_NAME(t.schema_id),
            CASE WHEN t.ledger_type <> 0 THEN 1 ELSE 0 END,
            t.create_date,
            t.modify_date,
            t.ledger_type_desc
        FROM sys.tables t
        WHERE t.ledger_type <> 0;
    ');
END

SELECT
    DatabaseName,
    ControlType,
    ObjectName,
    SchemaName,
    IsEnabled,
    CreateDate,
    ModifyDate,
    ExtraDetail
FROM #DataProtection
ORDER BY ControlType, SchemaName, ObjectName;

DROP TABLE #DataProtection;
