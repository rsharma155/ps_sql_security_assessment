/* SQL_Security_Assessment - Recent backup encryption + immutability-oriented cues (msdb) */
SELECT TOP (200)
    bs.database_name AS DatabaseName,
    bs.type AS BackupTypeCode,
    CASE bs.type
        WHEN 'D' THEN 'Full'
        WHEN 'I' THEN 'Differential'
        WHEN 'L' THEN 'Log'
        WHEN 'F' THEN 'File/Filegroup'
        WHEN 'G' THEN 'Differential file'
        WHEN 'P' THEN 'Partial'
        WHEN 'Q' THEN 'Differential partial'
        ELSE bs.type
    END AS BackupType,
    bs.backup_start_date AS BackupStartDate,
    bs.backup_finish_date AS BackupFinishDate,
    bs.is_encrypted AS IsEncrypted,
    bs.encryptor_type AS EncryptorType,
    bs.user_name AS BackupUser,
    bmf.physical_device_name AS PhysicalDeviceName,
    bmf.device_type AS DeviceType,
    CASE
        WHEN bmf.physical_device_name LIKE 'http%' OR bmf.physical_device_name LIKE 'https%' THEN 1
        ELSE 0
    END AS IsUrlBackup,
    CASE
        WHEN UPPER(bmf.physical_device_name) IN (N'NUL', N'NULL')
          OR bmf.physical_device_name LIKE N'NUL%'
            THEN 1
        ELSE 0
    END AS IsNulDevice,
    CASE
        WHEN bmf.physical_device_name LIKE N'%blob.core.windows.net%'
          OR bmf.physical_device_name LIKE N'%dfs.core.windows.net%'
          OR bmf.physical_device_name LIKE N'%blob.storage.azure.net%'
            THEN 1
        ELSE 0
    END AS IsAzureBlobUrl,
    CASE
        WHEN bs.is_encrypted = 1 THEN 'OK'
        WHEN UPPER(bmf.physical_device_name) IN (N'NUL', N'NULL') THEN 'Review'
        WHEN bs.type IN ('D', 'I', 'L') THEN 'Review'
        ELSE 'Info'
    END AS HardeningHint
FROM msdb.dbo.backupset bs
INNER JOIN msdb.dbo.backupmediafamily bmf ON bs.media_set_id = bmf.media_set_id
WHERE bs.backup_finish_date >= DATEADD(day, -30, GETDATE())
ORDER BY
    CASE WHEN ISNULL(bs.is_encrypted, 0) = 0 THEN 0 ELSE 1 END,
    CASE WHEN UPPER(ISNULL(bmf.physical_device_name, N'')) IN (N'NUL', N'NULL') THEN 0 ELSE 1 END,
    bs.backup_finish_date DESC;
