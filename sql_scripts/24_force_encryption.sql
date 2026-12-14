/* SQL_Security_Assessment - Force Encryption / TLS (xp_instance_regread + connection evidence)

   NOTE: ForceEncryption / Certificate / HideInstance / ForceStrict live on the
   SuperSocketNetLib key itself. sys.dm_server_registry typically returns only
   Tcp/Np/Sm *subkeys*, so those values are usually missing from the DMV.
   xp_instance_regread is the supported T-SQL read path; it may require higher
   privileges than VIEW SERVER STATE and will fail gracefully into Collection Errors.
*/
SET NOCOUNT ON;

IF OBJECT_ID('tempdb..#ForceEncryption') IS NOT NULL DROP TABLE #ForceEncryption;
CREATE TABLE #ForceEncryption (
    RegistryKey nvarchar(256) NULL,
    ValueName nvarchar(128) NOT NULL,
    ValueData nvarchar(512) NULL,
    HardeningHint nvarchar(32) NULL,
    SourceMethod nvarchar(64) NOT NULL
);

DECLARE @ForceEncryption int = NULL;
DECLARE @ForceStrict int = NULL;
DECLARE @HideInstance int = NULL;
DECLARE @Certificate nvarchar(512) = NULL;
DECLARE @RegPath nvarchar(256) = N'SOFTWARE\Microsoft\MSSQLServer\MSSQLServer\SuperSocketNetLib';
DECLARE @RegOk bit = 0;

BEGIN TRY
    EXEC master.dbo.xp_instance_regread
        N'HKEY_LOCAL_MACHINE',
        @RegPath,
        N'ForceEncryption',
        @ForceEncryption OUTPUT;
    SET @RegOk = 1;
END TRY
BEGIN CATCH
    SET @RegOk = 0;
END CATCH;

IF @RegOk = 1
BEGIN
    BEGIN TRY
        EXEC master.dbo.xp_instance_regread
            N'HKEY_LOCAL_MACHINE',
            @RegPath,
            N'ForceStrict',
            @ForceStrict OUTPUT;
    END TRY
    BEGIN CATCH
        SET @ForceStrict = NULL;
    END CATCH;

    BEGIN TRY
        EXEC master.dbo.xp_instance_regread
            N'HKEY_LOCAL_MACHINE',
            @RegPath,
            N'HideInstance',
            @HideInstance OUTPUT;
    END TRY
    BEGIN CATCH
        SET @HideInstance = NULL;
    END CATCH;

    BEGIN TRY
        EXEC master.dbo.xp_instance_regread
            N'HKEY_LOCAL_MACHINE',
            @RegPath,
            N'Certificate',
            @Certificate OUTPUT;
    END TRY
    BEGIN CATCH
        SET @Certificate = NULL;
    END CATCH;

    INSERT INTO #ForceEncryption (RegistryKey, ValueName, ValueData, HardeningHint, SourceMethod)
    VALUES
        (@RegPath, N'ForceEncryption', CAST(@ForceEncryption AS nvarchar(32)),
         CASE WHEN @ForceEncryption = 1 THEN N'OK' WHEN @ForceEncryption = 0 THEN N'Review' ELSE N'Info' END,
         N'xp_instance_regread'),
        (@RegPath, N'ForceStrict', CAST(@ForceStrict AS nvarchar(32)),
         CASE WHEN @ForceStrict = 1 THEN N'OK' WHEN @ForceStrict = 0 THEN N'Info' ELSE N'Info' END,
         N'xp_instance_regread'),
        (@RegPath, N'HideInstance', CAST(@HideInstance AS nvarchar(32)),
         CASE WHEN @HideInstance = 1 THEN N'OK' WHEN @HideInstance = 0 THEN N'Review' ELSE N'Info' END,
         N'xp_instance_regread'),
        (@RegPath, N'Certificate', COALESCE(NULLIF(LTRIM(RTRIM(@Certificate)), N''), N''),
         CASE WHEN NULLIF(LTRIM(RTRIM(@Certificate)), N'') IS NOT NULL THEN N'OK' ELSE N'Review' END,
         N'xp_instance_regread');
END

-- Supplemental: current session encryption (does not prove Force Encryption globally)
INSERT INTO #ForceEncryption (RegistryKey, ValueName, ValueData, HardeningHint, SourceMethod)
SELECT
    N'sys.dm_exec_connections',
    N'CurrentSessionEncryptOption',
    CONVERT(nvarchar(128), c.encrypt_option),
    CASE
        WHEN c.encrypt_option = N'TRUE' THEN N'OK'
        ELSE N'Review'
    END,
    N'dm_exec_connections'
FROM sys.dm_exec_connections c
WHERE c.session_id = @@SPID;

-- Also surface Tcp protocol enabled flags from dm_server_registry when present
INSERT INTO #ForceEncryption (RegistryKey, ValueName, ValueData, HardeningHint, SourceMethod)
SELECT
    r.registry_key,
    r.value_name,
    LEFT(CAST(r.value_data AS nvarchar(512)), 256),
    N'Info',
    N'dm_server_registry'
FROM sys.dm_server_registry r
WHERE r.registry_key LIKE N'%SuperSocketNetLib%'
  AND r.value_name IN (N'Enabled', N'DisplayName', N'ListenOnAllIPs', N'TcpPort', N'TcpDynamicPorts');

SELECT
    RegistryKey,
    ValueName,
    ValueData,
    HardeningHint,
    SourceMethod
FROM #ForceEncryption
ORDER BY
    CASE ValueName
        WHEN N'ForceEncryption' THEN 0
        WHEN N'ForceStrict' THEN 1
        WHEN N'Certificate' THEN 2
        WHEN N'HideInstance' THEN 3
        WHEN N'CurrentSessionEncryptOption' THEN 4
        ELSE 5
    END,
    RegistryKey;

DROP TABLE #ForceEncryption;
