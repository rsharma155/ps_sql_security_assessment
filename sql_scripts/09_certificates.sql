/* SQL_Security_Assessment - Certificates, asymmetric and symmetric keys (master)
   Includes usage hints so expired unused lab certs are not treated like live TDE material.
*/
SELECT
    'Certificate' AS ObjectType,
    c.name AS ObjectName,
    c.certificate_id AS ObjectId,
    c.principal_id AS PrincipalId,
    sp.name AS OwnerName,
    c.pvt_key_encryption_type_desc AS PrivateKeyEncryption,
    c.is_active_for_begin_dialog AS ActiveForBeginDialog,
    c.issuer_name AS IssuerName,
    c.subject AS Subject,
    CONVERT(varchar(128), c.thumbprint, 1) AS Thumbprint,
    c.start_date AS StartDate,
    c.expiry_date AS ExpiryDate,
    DATEDIFF(day, GETDATE(), c.expiry_date) AS DaysUntilExpiry,
    CASE
        WHEN c.expiry_date IS NULL THEN 'Unknown'
        WHEN c.expiry_date < GETDATE() THEN 'Expired'
        WHEN DATEDIFF(day, GETDATE(), c.expiry_date) <= 7 THEN 'ExpiringWithin7Days'
        WHEN DATEDIFF(day, GETDATE(), c.expiry_date) <= 15 THEN 'ExpiringWithin15Days'
        WHEN DATEDIFF(day, GETDATE(), c.expiry_date) <= 30 THEN 'ExpiringWithin30Days'
        WHEN DATEDIFF(day, GETDATE(), c.expiry_date) <= 60 THEN 'ExpiringWithin60Days'
        WHEN DATEDIFF(day, GETDATE(), c.expiry_date) <= 90 THEN 'ExpiringWithin90Days'
        ELSE 'OK'
    END AS ExpiryStatus,
    CASE WHEN c.pvt_key_encryption_type = 'NA' THEN 0 ELSE 1 END AS HasPrivateKey,
    CAST(NULL AS nvarchar(128)) AS AlgorithmDesc,
    CAST(NULL AS int) AS KeyLength,
    CAST(NULL AS nvarchar(32)) AS KeyStrengthHint,
    CASE
        WHEN EXISTS (
            SELECT 1
            FROM sys.dm_database_encryption_keys ek
            WHERE ek.encryptor_thumbprint = c.thumbprint
        ) THEN 1 ELSE 0
    END AS UsedByTde,
    CASE
        WHEN c.is_active_for_begin_dialog = 1 THEN 1 ELSE 0
    END AS UsedForServiceBrokerDialog,
    CASE
        WHEN EXISTS (
            SELECT 1
            FROM sys.dm_database_encryption_keys ek
            WHERE ek.encryptor_thumbprint = c.thumbprint
        )
        OR c.is_active_for_begin_dialog = 1
            THEN 1
        ELSE 0
    END AS IsInUseHint
FROM sys.certificates c
LEFT JOIN sys.database_principals sp ON c.principal_id = sp.principal_id

UNION ALL

SELECT
    'AsymmetricKey' AS ObjectType,
    ak.name AS ObjectName,
    ak.asymmetric_key_id AS ObjectId,
    ak.principal_id AS PrincipalId,
    sp.name AS OwnerName,
    ak.pvt_key_encryption_type_desc AS PrivateKeyEncryption,
    CAST(NULL AS bit) AS ActiveForBeginDialog,
    CAST(NULL AS nvarchar(4000)) AS IssuerName,
    CAST(NULL AS nvarchar(4000)) AS Subject,
    CONVERT(varchar(128), ak.thumbprint, 1) AS Thumbprint,
    CAST(NULL AS datetime) AS StartDate,
    CAST(NULL AS datetime) AS ExpiryDate,
    CAST(NULL AS int) AS DaysUntilExpiry,
    'N/A' AS ExpiryStatus,
    CASE WHEN ak.pvt_key_encryption_type = 'NA' THEN 0 ELSE 1 END AS HasPrivateKey,
    ak.algorithm_desc AS AlgorithmDesc,
    ak.key_length AS KeyLength,
    CASE
        WHEN ak.key_length IS NULL THEN 'Unknown'
        WHEN ak.key_length < 2048 THEN 'Weak'
        ELSE 'OK'
    END AS KeyStrengthHint,
    0 AS UsedByTde,
    0 AS UsedForServiceBrokerDialog,
    0 AS IsInUseHint
FROM sys.asymmetric_keys ak
LEFT JOIN sys.database_principals sp ON ak.principal_id = sp.principal_id

UNION ALL

SELECT
    'SymmetricKey' AS ObjectType,
    sk.name AS ObjectName,
    sk.symmetric_key_id AS ObjectId,
    sk.principal_id AS PrincipalId,
    sp.name AS OwnerName,
    CAST(sk.key_guid AS nvarchar(64)) AS PrivateKeyEncryption,
    CAST(NULL AS bit) AS ActiveForBeginDialog,
    CAST(NULL AS nvarchar(4000)) AS IssuerName,
    CAST(NULL AS nvarchar(4000)) AS Subject,
    CAST(NULL AS varchar(128)) AS Thumbprint,
    sk.create_date AS StartDate,
    CAST(NULL AS datetime) AS ExpiryDate,
    CAST(NULL AS int) AS DaysUntilExpiry,
    'N/A' AS ExpiryStatus,
    1 AS HasPrivateKey,
    sk.algorithm_desc AS AlgorithmDesc,
    sk.key_length AS KeyLength,
    CASE
        WHEN sk.key_length IS NULL THEN 'Unknown'
        WHEN sk.key_length < 128 THEN 'Weak'
        ELSE 'OK'
    END AS KeyStrengthHint,
    0 AS UsedByTde,
    0 AS UsedForServiceBrokerDialog,
    0 AS IsInUseHint
FROM sys.symmetric_keys sk
LEFT JOIN sys.database_principals sp ON sk.principal_id = sp.principal_id
WHERE sk.name NOT LIKE '##%'

ORDER BY ObjectType, ExpiryStatus, ObjectName;
