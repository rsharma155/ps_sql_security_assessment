# SQL Server Security Assessment — Initial Requirements Draft

> **Status:** Phase 1 implementation started (`Invoke-SqlSecurityAssessment.ps1` v0.1 — HTML + Excel). Requirements below remain the backlog north star.  
> **Repo:** https://github.com/rsharma155/ps_sql_security_assessment  
> **Goal:** A least-privilege PowerShell assessment tool that connects remotely to a target SQL Server instance and captures security-related configuration, access, encryption, and hardening posture.

---

## 1. Project Intent

Build a remote, read-oriented PowerShell assessment that:

- Connects with a **least-privilege account** (preferably Windows/SQL login with VIEW SERVER STATE / limited catalog rights — no sysadmin required for baseline scans where possible).
- Collects **security configuration, access control, privilege, encryption, TLS/certificate, and surface-area** evidence.
- Produces structured output (JSON / HTML / Markdown) suitable for audits, hardening reviews, and repeat assessments.
- Flags deviations against known hardening baselines (CIS SQL Server, Microsoft security baseline, STIG-aligned checks) where practical.
- Never performs destructive changes; assessment mode is **read-only** by design.

---

## 2. Connection & Least-Privilege Model

### 2.1 Connection options
- Windows Authentication (preferred for domain scenarios)
- SQL Authentication (fallback; discourage storing plaintext passwords)
- Azure AD / Microsoft Entra authentication (for Azure SQL / hybrid)
- Optional: named instance, port, Encrypt / TrustServerCertificate controls

### 2.2 Least-privilege guidance (target account)
Document and prefer a dedicated assessment principal with the **minimum** of:

| Right / Membership | Why |
|---|---|
| `VIEW SERVER STATE` | DMVs, sessions, endpoints, certificates metadata |
| `VIEW ANY DEFINITION` | Object definitions / securables visibility |
| `VIEW ANY DATABASE` | Enumerate databases without CONNECT to each |
| `CONNECT SQL` | Session establishment |
| Optional: `ALTER TRACE` | Only if SQL Trace / Extended Events deep inspection is required |
| Optional: membership in `##MS_DatabaseConnector##` / limited DB roles | Per-database permission inventory |

**Out of scope for least-privilege account:** `sysadmin`, `CONTROL SERVER`, ability to change configs, drop objects, or read secrets/plaintext keys.

### 2.3 Credential handling
- Accept PSCredential / SecureString / Windows integrated only
- Never log passwords or connection strings with secrets
- Support `-WhatIf` / dry-run connectivity check

---

## 3. Assessment Coverage Areas (Brainstorm)

### 3.1 Instance identity & patch posture
- Product version, edition, build, CU/GDR level
- Windows / host OS version (if reachable / linked)
- Unsupported / EOL builds
- Cluster / Always On / FCI / AG role detection
- Instance name, collation, service account identity (from catalog where visible)

### 3.2 Authentication & login security
- Windows vs Mixed Mode (`LoginMode`)
- Guest user status per database
- Orphaned users
- SQL logins with blank / weak / policy-exempt passwords (`is_policy_checked`, `is_expiration_checked`)
- Password age / must_change flags (where available)
- Disabled vs enabled logins
- Builtin\Administrators / local admin mappings (legacy risk)
- Contained database authentication enabled?
- Cross-db ownership chaining
- Remote access / remote admin connections

### 3.3 Privileges, roles & access control
- Server-level role memberships (`sysadmin`, `securityadmin`, `serveradmin`, `setupadmin`, `processadmin`, `diskadmin`, `dbcreator`, `bulkadmin`)
- Fixed server roles vs custom server roles (SQL 2012+)
- Explicit server permissions (`GRANT`/`DENY`/`REVOKE` on endpoints, logins, availability groups)
- Impersonation rights (`IMPERSONATE`)
- Database role memberships (db_owner, db_securityadmin, db_accessadmin, db_backupoperator, db_ddladmin, db_datawriter, db_datareader, db_deny*)
- Object-level permissions (tables, procs, schemas) — optionally scoped / sampled for large estates
- Ownership chains and suspicious `dbo` ownership by non-sa principals
- Application roles present
- Certificate/key-based module signing that elevates privileges

### 3.4 Surface area & dangerous features
- `xp_cmdshell` enabled
- OLE Automation (`Ole Automation Procedures`)
- CLR enabled / CLR strict security
- Ad Hoc Distributed Queries
- Cross DB Ownership Chaining (server + DB)
- Remote Access
- Scan for Startup Procs
- Database Mail / SQL Mail remnants
- Trustworthy database flag
- External scripts (`external scripts enabled` — R/Python/Java)
- PolyBase / Hadoop connectivity
- Filestream / FileTable exposure
- Contained features that widen attack surface

### 3.5 Network, endpoints & protocols
- TCP enabled / forced encryption
- Named Pipes / Shared Memory status (if discoverable)
- Server endpoints: TSQL, Service Broker, Database Mirroring, Always On, SOAP (legacy)
- Endpoint authentication & encryption state
- Hidden instance / non-default ports (document when known)
- Linked servers: providers, remote logins, RPC/RPC Out, data access, collation compatible
- OpenRowset / Ad hoc queries usage risk
- Alias / client network utility considerations (note only)

### 3.6 Encryption at rest & in transit
**At rest**
- Transparent Data Encryption (TDE) status per database
- TDE certificate / asymmetric key backing (existence, expiry awareness — not private key export)
- Backup encryption usage evidence (where catalogued)
- Always Encrypted column encryption keys / column master keys inventory
- Extensible Key Management (EKM) / Azure Key Vault provider presence

**In transit**
- Force Encryption (registry / configuration surface if remotely knowable; otherwise SQL endpoint encrypt flags)
- TLS protocol expectations (document host-side verification dependency)
- Certificate used for SSL/TLS: subject, thumbprint, expiry, self-signed vs CA-issued (from SQL certificate catalog + guidance for OS store check)
- `Encrypt=True` / TDS 8.0 considerations for modern clients

### 3.7 Certificates, keys & secrets hygiene
- Database master key presence per DB
- Service master key: last regenerated? (metadata only)
- Certificates: expiry, subject, start/expiry dates, private key present flag
- Asymmetric / symmetric keys inventory (algorithm, key length where exposed)
- Credentials in `sys.credentials` / proxy accounts
- Secrets in SQL Agent proxies
- Hard-coded secrets in Agent job steps / Linked Server passwords (detect patterns; do not dump secrets)
- Backup of certificates / DMK recommended checks (existence of backup evidence is often manual — flag as process control)

### 3.8 Auditing, logging & detection readiness
- SQL Server Audit: server audits, specifications, on-failure action, target type
- Default Trace enabled?
- C2 audit mode (legacy)
- Successful / failed login auditing (`LoginMode` / audit level)
- Error log retention count
- Extended Events sessions related to security (login failures, permission changes)
- Temporal history / change tracking as complementary controls (note only)
- Azure Defender / Microsoft Defender for SQL status (cloud/hybrid if applicable)

### 3.9 Authorization boundaries & multi-tenancy risks
- TRUSTWORTHY + db_owner combinations (privilege escalation classic)
- Database ownership by high-privilege logins
- `EXECUTE AS OWNER` modules in sensitive contexts
- Guest CONNECT in user databases
- Public role excessive grants
- Contained users vs server logins mix

### 3.10 SQL Agent, jobs & automation security
- Agent service account privileges (document when visible)
- Job owners (sysadmin-owned jobs)
- Proxy accounts and credential mappings
- Job steps invoking CmdExec / PowerShell / external programs
- Startup procedures
- Mail profiles / Database Mail accounts (SMTP exposure)

### 3.11 Replication, HA & secondary surfaces
- Replication publishers/subscribers/distributors present
- Snapshot folder permissions note (process control)
- Always On AG listener endpoints encryption/auth
- Log shipping / mirroring remnants
- SSISDB / Integration Services catalog permissions (if present)

### 3.12 Backup & recovery security controls
- Backup compression / encryption flags in recent backup history (`msdb`)
- Backup to NUL or unusual devices
- Who can back up / restore (role membership)
- Recovery model vs RPO expectations (security-adjacent integrity)

### 3.13 Row-level / data-centric controls (inventory)
- Row-Level Security policies present
- Dynamic Data Masking columns
- Always Encrypted columns
- Ledger tables (SQL 2022+)
- Sensitivity classifications / data classification labels (GDPR/CCPA alignment aid)

### 3.14 Cloud / hybrid specifics (when target is Azure SQL / Managed Instance / Arc)
- Firewall rules / VNet rules (Azure SQL)
- Private endpoint usage
- AAD-only authentication enforced?
- Auditing to Log Analytics / storage
- TDE with service-managed vs customer-managed keys (CMK)
- Microsoft Defender for SQL recommendations (high-level pointers)

### 3.15 Host / OS adjacent checks (optional remote modules)
> Many require Windows admin / SMB / WMI — keep **optional** and clearly separated from SQL-only scan.

- SQL service account: domain account vs virtual account vs LocalSystem
- Service account group membership / SeDebugPrivilege risk (high-level)
- TLS registry Schannel protocols / cipher suites
- SQL Server Configuration Manager protocol encryption
- Firewall rules for SQL ports
- Antivirus exclusion sanity (note only)
- Volume / NTFS permissions on data/log/backup directories

### 3.16 Compliance mapping (optional scoring layer)
Map findings to frameworks for reporting:

- CIS Microsoft SQL Server Benchmarks
- Microsoft SQL Server security baseline
- DISA STIG (SQL Server)
- NIST 800-53 families (AC, AU, SC, IA) — light mapping
- CIS Controls v8 (relevant safeguards)

---

## 4. Suggested Check Catalog (v1 Priority)

### P0 — Must have (first release)
1. Instance version / edition / patch level  
2. Authentication mode (Windows vs Mixed)  
3. Server role memberships (especially sysadmin)  
4. Dangerous configuration flags (`xp_cmdshell`, OLE Automation, Ad Hoc Distributed Queries, CLR, Trustworthy)  
5. Login inventory: policy/expiration, disabled, blank-password indicators  
6. Guest / public / orphaned users  
7. TDE status per database  
8. Certificate inventory + expiry  
9. Endpoint list + encryption/auth  
10. Linked servers + RPC/data access  
11. SQL Audit / login audit level / default trace  
12. SQL Agent job owners + CmdExec/PowerShell steps  
13. Force encryption / TLS certificate metadata (best effort)  
14. Database ownership + TRUSTWORTHY  

### P1 — Should have
- Always Encrypted / RLS / DDM / ledger inventory  
- EKM / credential / proxy inventory  
- Extended Events security sessions  
- Contained DB auth / ownership chaining  
- Backup encryption evidence from `msdb`  
- Permission grants beyond fixed roles (server + sample DB)  
- Azure/hybrid firewall & AAD-only checks  

### P2 — Nice to have
- Full object-level ACL export  
- Host TLS/cipher suite scan via optional Windows remoting  
- CIS/STIG automated scoring with pass/fail/warn  
- Diff mode (compare two assessment JSON runs)  
- Central management server / registered server batch mode  

---

## 5. Output & Reporting

### 5.1 Artifacts
- `assessment-<instance>-<timestamp>.json` — machine-readable evidence  
- `assessment-<instance>-<timestamp>.md` or `.html` — human report  
- Optional CSV extracts per domain (logins, perms, certs)

### 5.2 Finding model (proposed)
Each check emits:

```text
CheckId | Category | Title | Severity (Critical/High/Medium/Low/Info)
Status (Pass/Fail/Warn/Error/NotApplicable)
Evidence | Recommendation | FrameworkRefs[] | CollectedUtc
```

### 5.3 Severity examples
| Finding | Severity |
|---|---|
| `xp_cmdshell` enabled | Critical |
| Login in `sysadmin` unexpectedly | High |
| Mixed mode with weak SQL login policy | High |
| TDE disabled on user DB holding sensitive data | High (context-dependent) |
| Certificate expiring < 30 days | Medium |
| Default trace disabled | Low/Medium |
| Version is current CU | Info/Pass |

---

## 6. PowerShell Module Shape (design only — not implementing yet)

```text
SqlSecurityAssessment/
  SqlSecurityAssessment.psd1
  SqlSecurityAssessment.psm1
  Public/
    Connect-SqlSecurityTarget.ps1
    Invoke-SqlSecurityAssessment.ps1
    Export-SqlSecurityReport.ps1
  Private/
    Get-SqlInstanceInfo.ps1
    Get-SqlLoginSecurity.ps1
    Get-SqlRoleMembership.ps1
    Get-SqlSurfaceArea.ps1
    Get-SqlEncryptionState.ps1
    Get-SqlCertificateInventory.ps1
    Get-SqlEndpointSecurity.ps1
    Get-SqlAuditConfig.ps1
    Get-SqlAgentSecurity.ps1
    ...
  Queries/          # .sql files invoked via Invoke-Sqlcmd / SqlClient
  Baselines/        # CIS/STIG expectation maps
  Templates/        # HTML/Markdown report templates
```

### 6.1 Dependencies (candidates)
- Built-in: `System.Data.SqlClient` or `Microsoft.Data.SqlClient`
- Optional: `SqlServer` PowerShell module (`Invoke-Sqlcmd`)
- PowerShell 5.1 compatibility **and** PowerShell 7+ path
- No requirement for SSMS GUI

### 6.2 Non-goals (v1)
- Automated remediation / hardening apply
- Privilege escalation testing / offensive exploitation
- Reading or exporting private keys / plaintext secrets
- Full vulnerability CVE scanning of host OS
- Continuous agent-based monitoring (this is a point-in-time assessor)

---

## 7. Safety & Ethics Constraints

- Read-only queries only in assessment mode  
- Explicit confirmation for any future “remediate” commands (separate module/phase)  
- Redact secrets in logs and reports  
- Respect target change-control windows (connections still create sessions/audit noise)  
- Document required permissions so customers can approve the assessment login  

---

## 8. Acceptance Criteria for Later Implementation

1. Remotely connect to a named SQL instance with least-privilege credentials.  
2. Collect P0 checks without requiring `sysadmin`.  
3. Emit JSON + Markdown report with severities and recommendations.  
4. Gracefully degrade when a check lacks permission (`Status=Error` with clear reason).  
5. Run against SQL Server 2016+ (document best-effort for 2012/2014).  
6. Include a sample “expected least-privilege” grant script for the assessment login.  

---

## 9. Open Questions for Review

1. **Scope of targets:** On-prem SQL Server only first, or also Azure SQL DB / Managed Instance in v1?  
2. **Scoring:** Simple severity list vs CIS-aligned % score?  
3. **Depth of permissions crawl:** Server + DB roles only, or full object ACL export (can be huge)?  
4. **Host checks:** In-scope via WinRM/WMI, or strictly T-SQL-only for v1?  
5. **Report consumers:** Security team HTML, SIEM JSON ingest, or both?  
6. **Multi-instance:** Single instance per run first, or list-driven enterprise scan?  
7. **Baseline versions:** Which CIS benchmark edition/year to align with first?  
8. **Authentication:** Must Entra ID auth be in v1, or defer?  

---

## 10. Proposed Delivery Phases

| Phase | Deliverable |
|---|---|
| **0** | This requirements draft + repo bootstrap (**current**) |
| **1** | Connection helper + P0 collectors + JSON output |
| **2** | Markdown/HTML report + severity engine |
| **3** | P1 checks + baseline mapping (CIS) |
| **4** | Optional host TLS/service checks + multi-target runner |
| **5** | (Future) Guided remediation scripts — separate explicit mode |

---

## 11. References (to align implementation later)

- Microsoft SQL Server security best practices / surface area configuration  
- CIS Microsoft SQL Server Benchmarks  
- DISA STIG for MS SQL Server  
- Microsoft Docs: TDE, Always Encrypted, TLS connections, SQL Audit, contained databases  
- `sys.dm_server_services`, `sys.dm_tcp_listener_states`, `sys.certificates`, `sys.databases`, `sys.server_permissions`, `msdb` agent/backup tables  

---

## Review Checklist

Please mark or comment on:

- [ ] Coverage areas complete enough / anything missing?  
- [ ] P0 vs P1 priority agreement  
- [ ] Least-privilege permission set acceptable?  
- [ ] T-SQL-only vs optional host remoting for v1  
- [ ] Target platforms for v1 (on-prem / MI / Azure SQL)  
- [ ] Output formats required  
- [ ] Any organizational controls that must be included (e.g. mandatory encryption, AAD-only)  

Once reviewed, implementation of the PowerShell module can begin from Phase 1.
