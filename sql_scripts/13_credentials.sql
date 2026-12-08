/* SQL_Security_Assessment - Credentials and proxies */
SELECT
    c.credential_id AS CredentialId,
    c.name AS CredentialName,
    c.credential_identity AS CredentialIdentity,
    c.create_date AS CreateDate,
    c.modify_date AS ModifyDate,
    c.target_type AS TargetType,
    c.target_id AS TargetId,
    p.name AS ProxyName,
    p.enabled AS ProxyEnabled,
    p.description AS ProxyDescription
FROM sys.credentials c
LEFT JOIN msdb.dbo.sysproxies p ON c.credential_id = p.credential_id
ORDER BY c.name;
