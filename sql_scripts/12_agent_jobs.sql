/* SQL_Security_Assessment - SQL Agent jobs with elevated / external steps */
SELECT
    j.name AS JobName,
    j.enabled AS IsEnabled,
    j.date_created AS DateCreated,
    j.date_modified AS DateModified,
    SUSER_SNAME(j.owner_sid) AS OwnerLogin,
    CASE WHEN IS_SRVROLEMEMBER('sysadmin', SUSER_SNAME(j.owner_sid)) = 1 THEN 1 ELSE 0 END AS OwnerIsSysadmin,
    js.step_id AS StepId,
    js.step_name AS StepName,
    js.subsystem AS Subsystem,
    CASE
        WHEN js.subsystem IN ('CmdExec', 'PowerShell', 'ActiveScripting') THEN 1
        ELSE 0
    END AS IsExternalStep,
    LEFT(js.command, 400) AS CommandPreview,
    p.name AS ProxyName,
    c.name AS CredentialName
FROM msdb.dbo.sysjobs j
INNER JOIN msdb.dbo.sysjobsteps js ON j.job_id = js.job_id
LEFT JOIN msdb.dbo.sysproxies p ON js.proxy_id = p.proxy_id
LEFT JOIN sys.credentials c ON p.credential_id = c.credential_id
ORDER BY
    OwnerIsSysadmin DESC,
    IsExternalStep DESC,
    j.name,
    js.step_id;
