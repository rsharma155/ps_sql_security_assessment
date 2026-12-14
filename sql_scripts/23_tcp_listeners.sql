/* SQL_Security_Assessment - TCP listeners (reachability surface inventory) */
SELECT
    l.listener_id AS ListenerId,
    l.ip_address AS IpAddress,
    l.port AS Port,
    l.type_desc AS ListenerType,
    l.state_desc AS StateDesc,
    l.is_ipv4 AS IsIpv4,
    CASE
        WHEN l.ip_address IS NULL OR l.ip_address IN (N'0.0.0.0', N'::', N'*') THEN 1
        ELSE 0
    END AS ListensOnAllInterfaces,
    CASE
        WHEN l.port IN (1433, 1434) THEN 1
        ELSE 0
    END AS IsDefaultSqlPort,
    CASE
        WHEN l.port IN (1433, 1434) THEN 'Review'
        WHEN l.ip_address IS NULL OR l.ip_address IN (N'0.0.0.0', N'::', N'*') THEN 'Review'
        ELSE 'OK'
    END AS HardeningHint
FROM sys.dm_tcp_listener_states l
ORDER BY
    CASE WHEN l.port IN (1433, 1434) THEN 0 ELSE 1 END,
    l.port,
    l.ip_address;
