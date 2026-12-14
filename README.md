# SQL Server Security Assessment

PowerShell collector that connects remotely to a SQL Server instance with a **least-privilege** account, gathers security hardening evidence, evaluates findings (CIS-aligned check IDs + Pass/Fail/Warn/NA), and writes **HTML** and **Excel** reports (plus an audit log).

Pattern and reporting style follow the existing `ps_report_collector` assessment collectors. Scope tracks `initial_requirement.md` and `SQL_Server_2022_2025_Security_Key_Areas.md`. Validation notes (CIS interpretation, limits, operator checklist): [`VALIDATION.md`](VALIDATION.md).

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
  - `msdb` read / `SQLAgentReaderRole` for Agent job inventory and backup history
  - Per-database CONNECT (or equivalent) for orphaned-user / role / public-permission crawls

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

# Certificate severity: -p = Production/UAT (Critical allowed), -d = Development (Warning max)
.\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql-prod' -WindowsAuthentication -p -OpenReport
.\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql-dev'  -WindowsAuthentication -d -OpenReport
```


Default **`-OutputFormat Both`** writes HTML + Excel + log under `.\output`:

```text
SQL_Security_Assessment_<server>_<timestamp>.html
SQL_Security_Assessment_<server>_<timestamp>.xlsx
SQL_Security_Assessment_<server>_<timestamp>.log
```

## What is collected (v0.4)

| Area | Evidence / findings |
|------|---------------------|
| Identity | Instance version/edition, services & service accounts, Entra/external logins |
| Surface area | xp_cmdshell, OLE Automation, CLR (+ strict security), Ad Hoc, chaining, remote access, startup procs, Database Mail, external scripts, PolyBase export, **REST/AI configs** |
| Access | Logins & password policy/expiration, BUILTIN admins, server roles/`CONTROL SERVER`, DB principals/roles/`db_owner`, orphaned users, guest CONNECT, **public grants** |
| Encryption | TDE, TRUSTWORTHY, certificates (60/30/15/7 expiry tiers), key length, Always Encrypted, **RLS/DDM/ledger** |
| Network / TLS | Endpoints, linked servers, **TCP listeners (1433/all-interfaces)**, **Force Encryption / ForceStrict / HideInstance / cert thumbprint** via registry DMV, assessment `TrustServerCertificate` warning |
| Auditing | SQL Audit objects, default trace, C2, **login AuditLevel**, **NumErrorLogs ≥ 12** |
| Backup | Recent backup encryption, NUL device detection, Azure URL cues, **backup actors vs sysadmin**, db_backupoperator overlap |
| AI / 2025 | `external rest endpoint` / AI runtimes, CIS **3.15** EXECUTE rights, external models |
| Agent | Job owners, CmdExec/PowerShell steps, credentials/proxies |
| Compliance | **CIS Baseline** Pass/Fail/Warn/NA + pass rate; **Process Controls** checklist (MFA/JIT/PAM, public reachability proof, immutable/WORM, restore drills, off-host audit, patch estate, AI data policy) |

Findings include **CheckId** + **CisRefs**. The summary shows a blended **Security Score** and a **CIS Pass Rate** (NA items excluded from the denominator).

## Layout

```text
ps_sql_security_assessment\
|-- Invoke-SqlSecurityAssessment.ps1   # entry point
|-- AssessmentSqlClient.ps1            # ADO.NET helper
|-- SQL_Server_2022_2025_Security_Key_Areas.md
|-- VALIDATION.md
|-- initial_requirement.md
|-- README.md
|-- sql_scripts\                       # read-only collector SQL + grant sample
`-- output\                            # generated reports (gitignored)
```

## Notes

- Assessment is **read-only**; it does not remediate.
- Collectors degrade gracefully: permission/version failures land in **Collection Errors** without aborting the run.
- Private keys and plaintext secrets are never exported; Agent commands are truncated previews only.
- Process-control rows (MFA, JIT/PAM, immutable backup *proof*, external public-reachability probes) are intentionally **NA / manual** — the tool inventories what T-SQL can see and lists what ops must attest.
- Version **0.4.0** on branch `feature/sql-2022-2025-security-benchmark-upgrade`.
