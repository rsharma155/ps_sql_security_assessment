/* SQL_Security_Assessment - Login inventory and password policy */
SELECT
    sp.name AS LoginName,
    sp.type_desc AS LoginType,
    sp.is_disabled AS IsDisabled,
    sp.create_date AS CreateDate,
    sp.modify_date AS ModifyDate,
    sp.default_database_name AS DefaultDatabase,
    sp.default_language_name AS DefaultLanguage,
    CASE WHEN IS_SRVROLEMEMBER('sysadmin', sp.name) = 1 THEN 1 ELSE 0 END AS IsSysadmin,
    CASE WHEN IS_SRVROLEMEMBER('securityadmin', sp.name) = 1 THEN 1 ELSE 0 END AS IsSecurityAdmin,
    CASE WHEN IS_SRVROLEMEMBER('serveradmin', sp.name) = 1 THEN 1 ELSE 0 END AS IsServerAdmin,
    CASE WHEN IS_SRVROLEMEMBER('setupadmin', sp.name) = 1 THEN 1 ELSE 0 END AS IsSetupAdmin,
    CASE WHEN IS_SRVROLEMEMBER('processadmin', sp.name) = 1 THEN 1 ELSE 0 END AS IsProcessAdmin,
    CASE WHEN IS_SRVROLEMEMBER('diskadmin', sp.name) = 1 THEN 1 ELSE 0 END AS IsDiskAdmin,
    CASE WHEN IS_SRVROLEMEMBER('dbcreator', sp.name) = 1 THEN 1 ELSE 0 END AS IsDbCreator,
    CASE WHEN IS_SRVROLEMEMBER('bulkadmin', sp.name) = 1 THEN 1 ELSE 0 END AS IsBulkAdmin,
    sl.is_policy_checked AS IsPolicyChecked,
    sl.is_expiration_checked AS IsExpirationChecked,
    LOGINPROPERTY(sp.name, 'PasswordLastSetTime') AS PasswordLastSetTime,
    LOGINPROPERTY(sp.name, 'IsLocked') AS IsLocked,
    LOGINPROPERTY(sp.name, 'IsExpired') AS IsExpired,
    LOGINPROPERTY(sp.name, 'DaysUntilExpiration') AS DaysUntilExpiration,
    LOGINPROPERTY(sp.name, 'MustChange') AS MustChange,
    CASE WHEN sp.name = 'sa' THEN 1 ELSE 0 END AS IsSa,
    CASE
        WHEN sp.type = 'S' AND ISNULL(sl.is_policy_checked, 0) = 0 THEN 1
        ELSE 0
    END AS WeakPolicyFlag,
    CASE
        WHEN sp.name IN ('BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM', 'NT SERVICE\MSSQLSERVER') THEN 1
        WHEN sp.name LIKE 'NT SERVICE\%' THEN 1
        ELSE 0
    END AS BuiltinOrServicePrincipal
FROM sys.server_principals sp
LEFT JOIN sys.sql_logins sl ON sp.principal_id = sl.principal_id
WHERE sp.type IN ('S', 'U', 'G', 'E', 'X')
  AND sp.name NOT LIKE '##%'
ORDER BY IsSysadmin DESC, WeakPolicyFlag DESC, LoginType, LoginName;
