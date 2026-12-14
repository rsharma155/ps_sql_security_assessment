/* SQL_Security_Assessment - Recent backup encryption + immutability-oriented cues (msdb)
   Version-safe: msdb.dbo.backupset.is_encrypted exists SQL 2014+.
*/
SET NOCOUNT ON;

IF OBJECT_ID('tempdb..#BackupEnc') IS NOT NULL DROP TABLE #BackupEnc;
CREATE TABLE #BackupEnc (
    DatabaseName nvarchar(128) NULL,
    BackupTypeCode char(1) NULL,
    BackupType nvarchar(32) NULL,
    BackupStartDate datetime NULL,
    BackupFinishDate datetime NULL,
    IsEncrypted bit NULL,
    EncryptorType nvarchar(32) NULL,
    BackupUser nvarchar(128) NULL,
    PhysicalDeviceName nvarchar(260) NULL,
    DeviceType tinyint NULL,
    IsUrlBackup bit NULL,
    IsNulDevice bit NULL,
    IsAzureBlobUrl bit NULL,
    HardeningHint nvarchar(32) NULL
);

IF COL_LENGTH('msdb.dbo.backupset', 'is_encrypted') IS NOT NULL
BEGIN
    EXEC(N'
        INSERT INTO #BackupEnc (
            DatabaseName, BackupTypeCode, BackupType, BackupStartDate, BackupFinishDate,
            IsEncrypted, EncryptorType, BackupUser, PhysicalDeviceName, DeviceType,
            IsUrlBackup, IsNulDevice, IsAzureBlobUrl, HardeningHint
        )
        SELECT TOP (200)
            bs.database_name,
            bs.type,
            CASE bs.type
                WHEN ''D'' THEN ''Full''
                WHEN ''I'' THEN ''Differential''
                WHEN ''L'' THEN ''Log''
                WHEN ''F'' THEN ''File/Filegroup''
                WHEN ''G'' THEN ''Differential file''
                WHEN ''P'' THEN ''Partial''
                WHEN ''Q'' THEN ''Differential partial''
                ELSE bs.type
            END,
            bs.backup_start_date,
            bs.backup_finish_date,
            bs.is_encrypted,
            bs.encryptor_type,
            bs.user_name,
            bmf.physical_device_name,
            bmf.device_type,
            CASE
                WHEN bmf.physical_device_name LIKE ''http%'' OR bmf.physical_device_name LIKE ''https%'' THEN 1
                ELSE 0
            END,
            CASE
                WHEN UPPER(bmf.physical_device_name) IN (N''NUL'', N''NULL'')
                  OR bmf.physical_device_name LIKE N''NUL%''
                    THEN 1
                ELSE 0
            END,
            CASE
                WHEN bmf.physical_device_name LIKE N''%blob.core.windows.net%''
                  OR bmf.physical_device_name LIKE N''%dfs.core.windows.net%''
                  OR bmf.physical_device_name LIKE N''%blob.storage.azure.net%''
                    THEN 1
                ELSE 0
            END,
            CASE
                WHEN bs.is_encrypted = 1 THEN ''OK''
                WHEN UPPER(bmf.physical_device_name) IN (N''NUL'', N''NULL'') THEN ''Review''
                WHEN bs.type IN (''D'', ''I'', ''L'') THEN ''Review''
                ELSE ''Info''
            END
        FROM msdb.dbo.backupset bs
        INNER JOIN msdb.dbo.backupmediafamily bmf ON bs.media_set_id = bmf.media_set_id
        WHERE bs.backup_finish_date >= DATEADD(day, -30, GETDATE())
        ORDER BY
            CASE WHEN ISNULL(bs.is_encrypted, 0) = 0 THEN 0 ELSE 1 END,
            CASE WHEN UPPER(ISNULL(bmf.physical_device_name, N'''')) IN (N''NUL'', N''NULL'') THEN 0 ELSE 1 END,
            bs.backup_finish_date DESC;
    ');
END
ELSE
BEGIN
    -- Pre-2014: encryption metadata not available; still inventory recent backup targets.
    INSERT INTO #BackupEnc (
        DatabaseName, BackupTypeCode, BackupType, BackupStartDate, BackupFinishDate,
        IsEncrypted, EncryptorType, BackupUser, PhysicalDeviceName, DeviceType,
        IsUrlBackup, IsNulDevice, IsAzureBlobUrl, HardeningHint
    )
    SELECT TOP (200)
        bs.database_name,
        bs.type,
        CASE bs.type
            WHEN 'D' THEN 'Full'
            WHEN 'I' THEN 'Differential'
            WHEN 'L' THEN 'Log'
            ELSE bs.type
        END,
        bs.backup_start_date,
        bs.backup_finish_date,
        NULL,
        NULL,
        bs.user_name,
        bmf.physical_device_name,
        bmf.device_type,
        CASE
            WHEN bmf.physical_device_name LIKE 'http%' OR bmf.physical_device_name LIKE 'https%' THEN 1
            ELSE 0
        END,
        CASE
            WHEN UPPER(bmf.physical_device_name) IN (N'NUL', N'NULL')
              OR bmf.physical_device_name LIKE N'NUL%'
                THEN 1
            ELSE 0
        END,
        CASE
            WHEN bmf.physical_device_name LIKE N'%blob.core.windows.net%'
              OR bmf.physical_device_name LIKE N'%dfs.core.windows.net%'
                THEN 1
            ELSE 0
        END,
        'Info'
    FROM msdb.dbo.backupset bs
    INNER JOIN msdb.dbo.backupmediafamily bmf ON bs.media_set_id = bmf.media_set_id
    WHERE bs.backup_finish_date >= DATEADD(day, -30, GETDATE())
    ORDER BY bs.backup_finish_date DESC;
END

SELECT
    DatabaseName,
    BackupTypeCode,
    BackupType,
    BackupStartDate,
    BackupFinishDate,
    IsEncrypted,
    EncryptorType,
    BackupUser,
    PhysicalDeviceName,
    DeviceType,
    IsUrlBackup,
    IsNulDevice,
    IsAzureBlobUrl,
    HardeningHint
FROM #BackupEnc
ORDER BY
    CASE WHEN ISNULL(IsEncrypted, 0) = 0 THEN 0 ELSE 1 END,
    BackupFinishDate DESC;

DROP TABLE #BackupEnc;
