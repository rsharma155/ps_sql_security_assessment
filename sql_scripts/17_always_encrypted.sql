/* SQL_Security_Assessment - Always Encrypted keys (per database) */
SELECT
    DB_NAME() AS DatabaseName,
    'ColumnMasterKey' AS KeyType,
    cmk.name AS KeyName,
    cmk.create_date AS CreateDate,
    cmk.modify_date AS ModifyDate,
    cmk.key_store_provider_name AS KeyStoreProvider,
    LEFT(cmk.key_path, 256) AS KeyPath,
    CAST(NULL AS nvarchar(128)) AS Algorithm,
    CAST(NULL AS nvarchar(128)) AS ColumnMasterKeyName
FROM sys.column_master_keys cmk

UNION ALL

SELECT
    DB_NAME() AS DatabaseName,
    'ColumnEncryptionKey' AS KeyType,
    cek.name AS KeyName,
    cek.create_date AS CreateDate,
    cek.modify_date AS ModifyDate,
    CAST(NULL AS nvarchar(128)) AS KeyStoreProvider,
    CAST(NULL AS nvarchar(512)) AS KeyPath,
    cekv.encryption_algorithm_name AS Algorithm,
    cmk.name AS ColumnMasterKeyName
FROM sys.column_encryption_keys cek
LEFT JOIN sys.column_encryption_key_values cekv ON cek.column_encryption_key_id = cekv.column_encryption_key_id
LEFT JOIN sys.column_master_keys cmk ON cekv.column_master_key_id = cmk.column_master_key_id

ORDER BY KeyType, KeyName;
