/* SQL_Security_Assessment - Instance identity and patch posture */
SELECT
    CAST(SERVERPROPERTY('ServerName') AS nvarchar(256)) AS ServerName,
    CAST(SERVERPROPERTY('MachineName') AS nvarchar(256)) AS MachineName,
    CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)) AS InstanceName,
    CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)) AS ProductVersion,
    CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(128)) AS ProductLevel,
    CAST(SERVERPROPERTY('ProductUpdateLevel') AS nvarchar(128)) AS ProductUpdateLevel,
    CAST(SERVERPROPERTY('Edition') AS nvarchar(256)) AS Edition,
    CAST(SERVERPROPERTY('EngineEdition') AS int) AS EngineEdition,
    CAST(SERVERPROPERTY('IsClustered') AS int) AS IsClustered,
    CAST(SERVERPROPERTY('IsHadrEnabled') AS int) AS IsHadrEnabled,
    CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS int) AS WindowsAuthOnly,
    CAST(SERVERPROPERTY('Collation') AS nvarchar(128)) AS Collation,
    CAST(SERVERPROPERTY('LicenseType') AS nvarchar(128)) AS LicenseType,
    CAST(SERVERPROPERTY('NumLicenses') AS int) AS NumLicenses,
    @@VERSION AS VersionString,
    (SELECT local_net_address FROM sys.dm_exec_connections WHERE session_id = @@SPID) AS LocalNetAddress,
    (SELECT local_tcp_port FROM sys.dm_exec_connections WHERE session_id = @@SPID) AS LocalTcpPort;
