/* SQL_Security_Assessment - Linked servers */
SELECT
    s.name AS LinkedServerName,
    s.product AS Product,
    s.provider AS Provider,
    s.data_source AS DataSource,
    s.catalog AS CatalogName,
    s.is_linked AS IsLinked,
    s.is_remote_login_enabled AS IsRemoteLoginEnabled,
    s.is_rpc_out_enabled AS IsRpcOutEnabled,
    s.is_data_access_enabled AS IsDataAccessEnabled,
    s.is_collation_compatible AS IsCollationCompatible,
    s.uses_remote_collation AS UsesRemoteCollation,
    s.is_remote_proc_transaction_promotion_enabled AS IsRemoteProcPromotionEnabled,
    s.modify_date AS ModifyDate,
    ll.remote_name AS RemoteLoginName,
    sp.name AS LocalLoginName,
    ll.uses_self_credential AS UsesSelfCredential
FROM sys.servers s
LEFT JOIN sys.linked_logins ll ON s.server_id = ll.server_id
LEFT JOIN sys.server_principals sp ON ll.local_principal_id = sp.principal_id
WHERE s.is_linked = 1
ORDER BY s.name, LocalLoginName;
