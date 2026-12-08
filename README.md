# SQL Server Security Assessment

PowerShell collector that connects remotely to a SQL Server instance with a **least-privilege** account, gathers security hardening evidence, evaluates findings, and writes **HTML** and **Excel** reports (plus an audit log).

Pattern and reporting style follow the existing `ps_report_collector` assessment collectors; scope is security-focused (see `initial_requirement.md`).

## Prerequisites

- Windows PowerShell 5.1 or PowerShell 7+
- Network access to the SQL endpoint
- Built-in `System.Data.SqlClient` (no dbatools)
- **`ImportExcel`** module for Excel output (`-o Excel` / `Both`)

```powershell
Install-Module ImportExcel -Scope CurrentUser
```

- Assessment login with roughly:
  - `VIEW SERVER STATE`, `VIEW ANY DEFINITION`, `VIEW ANY DATABASE`, `CONNECT SQL`
  - `msdb` read / `SQLAgentReaderRole` for Agent job inventory
  - Per-database CONNECT (or equivalent) for orphaned-user / role crawls

Sample grant script: [`sql_scripts/CreateAssessmentUser.sql`](sql_scripts/CreateAssessmentUser.sql)

## Quick start

```powershell
# SQL authentication (least-privilege assessment login)
$cred = Get-Credential -UserName SqlSecAssess
.\Invoke-SqlSecurityAssessment.ps1 -ServerIP '192.168.1.100' -Credential $cred -OpenReport

# Windows authentication
.\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01\PROD' -WindowsAuthentication -OpenReport

# Excel only / HTML only
.\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01,1433' -Credential $cred -o Excel
.\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01' -Credential $cred -o Html

# Scope specific databases + TLS connection flags
.\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01' -Credential $cred `
    -Database 'AppDB,ClaimsDB' -Encrypt -TrustServerCertificate -OutputFormat Both
```

Default **`-OutputFormat Both`** writes HTML + Excel + log under `.\output`:

```text
SQL_Security_Assessment_<server>_<timestamp>.html
SQL_Security_Assessment_<server>_<timestamp>.xlsx
SQL_Security_Assessment_<server>_<timestamp>.log
```

## What is collected (v0.1 P0)

| Area | Evidence |
|------|----------|
| Identity | Instance version/edition, services & service accounts |
| Surface area | xp_cmdshell, OLE Automation, CLR, Ad Hoc queries, chaining, external scripts, … |
| Access | Logins & password policy, server roles/permissions, DB principals/roles, orphaned users, guest CONNECT |
| Encryption | TDE status, TRUSTWORTHY, certificates/expiry, Always Encrypted keys |
| Network | Endpoints (auth/encryption), linked servers (RPC Out / data access) |
| Auditing | SQL Server Audit objects, default trace, C2 |
| Agent | Job owners, CmdExec/PowerShell steps, credentials/proxies |

Findings are scored into Critical / Warning / Info with a simple security score on the summary page/sheet.

## Layout

```text
ps_sql_security_assessment\
|-- Invoke-SqlSecurityAssessment.ps1   # entry point
|-- AssessmentSqlClient.ps1            # ADO.NET helper
|-- initial_requirement.md             # requirements brainstorm
|-- README.md
|-- sql_scripts\                       # read-only collector SQL + grant sample
`-- output\                            # generated reports (gitignored)
```

## Notes

- Assessment is **read-only**; it does not remediate.
- Collectors degrade gracefully: permission/version failures land in **Collection Errors** without aborting the run.
- Private keys and plaintext secrets are never exported; Agent commands are truncated previews only.
- Host/OS TLS cipher suite scanning is deferred (optional WinRM phase later).
