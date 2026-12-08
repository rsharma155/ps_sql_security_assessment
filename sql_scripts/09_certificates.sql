/* SQL_Security_Assessment - Certificates and asymmetric keys (master) */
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
    c.thumbprint AS Thumbprint,
    c.start_date AS StartDate,
    c.expiry_date AS ExpiryDate,
    DATEDIFF(day, GETDATE(), c.expiry_date) AS DaysUntilExpiry,
    CASE
        WHEN c.expiry_date IS NULL THEN 'Unknown'
        WHEN c.expiry_date < GETDATE() THEN 'Expired'
        WHEN DATEDIFF(day, GETDATE(), c.expiry_date) <= 30 THEN 'ExpiringSoon'
        WHEN DATEDIFF(day, GETDATE(), c.expiry_date) <= 90 THEN 'ExpiringWithin90Days'
        ELSE 'OK'
    END AS ExpiryStatus,
    CASE WHEN c.pvt_key_encryption_type = 'NA' THEN 0 ELSE 1 END AS HasPrivateKey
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
    NULL AS ActiveForBeginDialog,
    NULL AS IssuerName,
    NULL AS Subject,
    ak.thumbprint AS Thumbprint,
    NULL AS StartDate,
    NULL AS ExpiryDate,
    NULL AS DaysUntilExpiry,
    'N/A' AS ExpiryStatus,
    CASE WHEN ak.pvt_key_encryption_type = 'NA' THEN 0 ELSE 1 END AS HasPrivateKey
FROM sys.asymmetric_keys ak
LEFT JOIN sys.database_principals sp ON ak.principal_id = sp.principal_id

ORDER BY ObjectType, ExpiryStatus, ObjectName;
