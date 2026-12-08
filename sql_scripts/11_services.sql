/* SQL_Security_Assessment - SQL services and service accounts */
SELECT
    servicename AS ServiceName,
    startup_type_desc AS StartupType,
    status_desc AS Status,
    process_id AS ProcessId,
    last_startup_time AS LastStartupTime,
    service_account AS ServiceAccount,
    filename AS BinaryPath,
    is_clustered AS IsClustered,
    cluster_nodename AS ClusterNodeName,
    instant_file_initialization_enabled AS InstantFileInitEnabled
FROM sys.dm_server_services
ORDER BY servicename;
