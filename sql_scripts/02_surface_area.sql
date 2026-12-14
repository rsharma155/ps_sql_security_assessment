/* SQL_Security_Assessment - Dangerous configuration / surface area (+ 2025 AI/REST) */
SELECT
    c.name AS ConfigurationName,
    CAST(c.value AS int) AS ConfiguredValue,
    CAST(c.value_in_use AS int) AS ValueInUse,
    c.description AS Description,
    CASE
        WHEN c.name IN (
            'xp_cmdshell',
            'Ole Automation Procedures',
            'Ad Hoc Distributed Queries',
            'cross db ownership chaining',
            'remote access',
            'scan for startup procs',
            'Database Mail XPs',
            'external rest endpoint enabled',
            'external AI runtimes enabled'
        ) AND CAST(c.value_in_use AS int) = 1 THEN 'Review'
        WHEN c.name = 'clr enabled' AND CAST(c.value_in_use AS int) = 1 THEN 'Review'
        WHEN c.name = 'clr strict security' AND CAST(c.value_in_use AS int) = 0 THEN 'Review'
        WHEN c.name = 'external scripts enabled' AND CAST(c.value_in_use AS int) = 1 THEN 'Review'
        WHEN c.name = 'default trace enabled' AND CAST(c.value_in_use AS int) = 0 THEN 'Review'
        WHEN c.name = 'remote admin connections' AND CAST(c.value_in_use AS int) = 1 THEN 'Review'
        ELSE 'OK'
    END AS HardeningHint
FROM sys.configurations c
WHERE c.name IN (
    'xp_cmdshell',
    'Ole Automation Procedures',
    'clr enabled',
    'clr strict security',
    'Ad Hoc Distributed Queries',
    'cross db ownership chaining',
    'remote access',
    'remote admin connections',
    'scan for startup procs',
    'Database Mail XPs',
    'external scripts enabled',
    'default trace enabled',
    'c2 audit mode',
    'common criteria compliance enabled',
    'contained database authentication',
    'filestream access level',
    'Agent XPs',
    'SMO and DMO XPs',
    'external rest endpoint enabled',
    'external AI runtimes enabled',
    'polybase enabled',
    'allow polybase export',
    'hadoop connectivity'
)
ORDER BY c.name;
