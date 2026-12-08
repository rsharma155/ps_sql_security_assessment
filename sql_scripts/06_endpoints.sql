/* SQL_Security_Assessment - Endpoints and encryption/auth */
SELECT
    e.name AS EndpointName,
    e.endpoint_id AS EndpointId,
    e.protocol_desc AS Protocol,
    e.type_desc AS EndpointType,
    e.state_desc AS State,
    e.is_admin_endpoint AS IsAdminEndpoint,
    COALESCE(m.connection_auth_desc, s.connection_auth_desc, N'N/A') AS AuthScheme,
    CASE
        WHEN m.endpoint_id IS NOT NULL THEN
            CASE m.is_encryption_enabled WHEN 1 THEN N'Enabled' ELSE N'Disabled' END
        WHEN s.endpoint_id IS NOT NULL THEN
            CASE
                WHEN s.encryption_algorithm_desc IS NULL OR s.encryption_algorithm_desc IN (N'NONE', N'None')
                    THEN N'Disabled'
                ELSE N'Enabled'
            END
        ELSE N'N/A'
    END AS EncryptionState,
    COALESCE(m.encryption_algorithm_desc, s.encryption_algorithm_desc, N'N/A') AS EncryptionAlgorithm,
    te.port AS TcpPort,
    te.is_dynamic_port AS IsDynamicPort,
    te.ip_address AS IpAddress
FROM sys.endpoints e
LEFT JOIN sys.tcp_endpoints te ON e.endpoint_id = te.endpoint_id
LEFT JOIN sys.database_mirroring_endpoints m ON e.endpoint_id = m.endpoint_id
LEFT JOIN sys.service_broker_endpoints s ON e.endpoint_id = s.endpoint_id
ORDER BY e.type_desc, e.name;
