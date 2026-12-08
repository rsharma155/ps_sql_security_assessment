/* SQL_Security_Assessment - TDE and database encryption flags */
SELECT
    d.name AS DatabaseName,
    d.database_id AS DatabaseId,
    d.state_desc AS State,
    d.recovery_model_desc AS RecoveryModel,
    d.is_encrypted AS TdeEnabled,
    d.is_trustworthy_on AS Trustworthy,
    d.is_db_chaining_on AS DbChaining,
    d.is_broker_enabled AS BrokerEnabled,
    d.is_auto_close_on AS AutoClose,
    d.containment_desc AS Containment,
    d.owner_sid AS OwnerSid,
    sp.name AS OwnerLoginName,
    ek.encryption_state AS EncryptionState,
    CASE ek.encryption_state
        WHEN 0 THEN 'No encryption key'
        WHEN 1 THEN 'Unencrypted'
        WHEN 2 THEN 'Encryption in progress'
        WHEN 3 THEN 'Encrypted'
        WHEN 4 THEN 'Key change in progress'
        WHEN 5 THEN 'Decryption in progress'
        WHEN 6 THEN 'Protection change in progress'
        ELSE CAST(ek.encryption_state AS nvarchar(16))
    END AS EncryptionStateDesc,
    ek.percent_complete AS PercentComplete,
    ek.key_algorithm AS KeyAlgorithm,
    ek.key_length AS KeyLength,
    ek.encryptor_type AS EncryptorType,
    c.name AS EncryptorCertificate
FROM sys.databases d
LEFT JOIN sys.server_principals sp ON d.owner_sid = sp.sid
LEFT JOIN sys.dm_database_encryption_keys ek ON d.database_id = ek.database_id
LEFT JOIN sys.certificates c ON ek.encryptor_thumbprint = c.thumbprint
WHERE d.database_id > 4 OR d.name IN ('master', 'msdb', 'model')
ORDER BY
    CASE WHEN d.is_trustworthy_on = 1 THEN 0 ELSE 1 END,
    CASE WHEN d.is_encrypted = 0 AND d.database_id > 4 THEN 0 ELSE 1 END,
    d.name;
