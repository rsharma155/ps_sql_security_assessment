# SQL Security Assessment — Validation Notes

**Branch:** `feature/sql-2022-2025-security-benchmark-upgrade`  
**Script version:** 0.4.0  
**North star:** `SQL_Server_2022_2025_Security_Key_Areas.md`  
**Last reviewed:** 2026-03-14

This document records what the tool actually validates, how the CIS-style report should be interpreted, known limits, and what operators must still check manually.

---

## 1. Verdict

The collector is a **CIS-aligned, read-only security assessment** for SQL Server (on-prem / hybrid-oriented). It:

- Collects catalog/DMV/`msdb` evidence via least-privilege T-SQL where possible
- Emits **Critical / Warning / Info** findings with custom `CheckId` + `CisRefs`
- Builds a **CIS Baseline** with **Pass / Fail / Warn / NA** and a **CIS Pass Rate**
- Lists **Process Controls** that cannot be fully proven from T-SQL

It is **not** a certified CIS Benchmark product and does **not** use official CIS recommendation IDs (for example `2.1.1`) unless later mapped explicitly from the PDFs.

---

## 2. How to read the “CIS report”

| Artifact | Meaning |
|----------|---------|
| Findings | Severity-ranked issues for remediation |
| `CheckId` | Internal stable ID (e.g. `SA-01`, `TLS-02`, `PROC-03`) |
| `CisRefs` | Section-aligned label (e.g. `CIS §2`, `CIS 2025 §3.15`) — not a PDF line number |
| CIS Baseline | Pass/Fail/Warn from automated evidence; NA = manual/process |
| CIS Pass Rate | `Pass / (Pass + Fail + Warn)`; **NA excluded** from denominator |
| Security Score | Blended finding severity + CIS pass-rate component |

**Rule of thumb:** treat Fail first, then Warning findings, then use NA Process Controls as an attestation checklist. Do not quote the pass rate as an audited CIS certification score.

---

## 3. Collector inventory (sql_scripts)

| Script | Section | Validates |
|--------|---------|-----------|
| `01_instance_info.sql` | Instance Info | Version/edition/CU strings, Windows-auth-only, listener port of current connection |
| `02_surface_area.sql` | Surface Area | Dangerous configs + REST/AI/PolyBase export flags |
| `03_logins.sql` | Logins | SQL/Windows/Entra principals, policy/expiration, sa, builtin flags |
| `04_server_roles.sql` | Server Role Membership | Fixed/custom server role members |
| `05_server_permissions.sql` | Server Permissions | Explicit server grants (e.g. CONTROL SERVER) |
| `06_endpoints.sql` | Endpoints | Endpoint auth/encryption |
| `07_linked_servers.sql` | Linked Servers | RPC Out / data access mappings |
| `08_encryption_tde.sql` | Encryption and TDE | TDE, TRUSTWORTHY, DB chaining, owners |
| `09_certificates.sql` | Certificates | Cert expiry tiers, asymmetric/symmetric key length (**master** context) |
| `10_audit_config.sql` | Audit Configuration | Server audits/specs, default trace, C2 |
| `11_services.sql` | SQL Services | Service accounts / startup |
| `12_agent_jobs.sql` | Agent Jobs | Owners, CmdExec/PowerShell steps, proxies |
| `13_credentials.sql` | Credentials | Credentials / proxies inventory |
| `14_database_principals.sql` | Database Principals | Users, guest CONNECT, role flags |
| `15_orphaned_users.sql` | Orphaned Users | Orphans per DB |
| `16_db_role_members.sql` | Database Role Members | db_owner / backupoperator / etc. |
| `17_always_encrypted.sql` | Always Encrypted | CMK/CEK inventory |
| `18_login_audit_errorlogs.sql` | Login Audit and Error Logs | AuditLevel, NumErrorLogs (registry DMV) |
| `19_backup_encryption.sql` | Backup Encryption | 30-day backup encrypt / NUL / Azure URL cues |
| `20_data_protection.sql` | Data Protection | RLS / DDM / ledger (version-safe) |
| `21_ai_rest_egress.sql` | AI REST Egress | CIS 3.15 EXECUTE rights + external models |
| `22_public_permissions.sql` | Public Permissions | Non-default public grants on user securables |
| `23_tcp_listeners.sql` | TCP Listeners | 1433/1434 and all-interfaces binds |
| `24_force_encryption.sql` | Force Encryption | ForceEncryption / ForceStrict / HideInstance / Certificate via **xp_instance_regread**, plus session encrypt_option |
| `25_backup_operators.sql` | Backup Operators | Backup grants + recent backup actors vs sysadmin |
| `CreateAssessmentUser.sql` | (setup) | Sample least-privilege grants |

PowerShell entry point: `Invoke-SqlSecurityAssessment.ps1`  
SQL client helper: `AssessmentSqlClient.ps1`

---

## 4. Automated checks (high level)

### Surface / hardening (CIS §2)
- xp_cmdshell, OLE Automation, Ad Hoc Distributed Queries
- CLR + CLR strict security
- Cross-DB ownership chaining, remote access, startup procs
- Database Mail XPs, external scripts
- TRUSTWORTHY / DB chaining
- External REST endpoint / AI runtimes / PolyBase export (2025-oriented)

### Authentication / authorization (CIS §3)
- Windows-only vs Mixed Mode
- sa enabled, BUILTIN\Administrators / SYSTEM logins
- sysadmin membership, SQL logins in sysadmin, CONTROL SERVER
- guest CONNECT, orphaned users, public grants, non-dbo db_owner
- Entra/EXTERNAL login inventory

### Password policy (CIS §4)
- CHECK_POLICY / CHECK_EXPIRATION on SQL logins

### Auditing (CIS §5)
- Default trace, SQL Audit present/enabled, C2 note
- Login AuditLevel (prefer both failed + successful)
- NumErrorLogs ≥ 12

### Encryption / TLS (CIS §7)
- TDE inventory, Always Encrypted inventory
- Certificate expiry (60/30/15/7), weak key length
- Force Encryption / Force Strict / TLS cert thumbprint (when readable)
- Assessment run with `TrustServerCertificate=True` flagged
- Endpoint encryption disabled (mirroring / Service Broker)

### Network
- Linked server RPC Out
- Default SQL ports, all-interfaces listeners

### Backup / ransomware-adjacent
- Unencrypted or missing recent backups
- Backup to NUL
- Azure URL backup cues
- sysadmin performing backups / db_backupoperator overlap

### AI / REST (CIS 2025 §3.15 + research)
- REST/AI configs enabled
- EXECUTE on `sp_invoke_external_rest_endpoint` / `EXECUTE ANY EXTERNAL ENDPOINT`
- External model HTTP vs HTTPS

---

## 5. Process controls (NA — must attest)

These appear under **Process Controls** and CIS status **NA**:

| CheckId | Control |
|---------|---------|
| PROC-01 | MFA for privileged SQL admin access |
| PROC-02 | JIT / time-boxed vendor access |
| PROC-03 | No public 1433/1434 reachability (firewall/NSG/external probe) |
| PROC-04 | Immutable / WORM backup retention proof |
| PROC-05 | Clean-room restore + CHECKDB drill |
| PROC-06 | Off-host audit forwarder heartbeat |
| PROC-07 | Patch currency beyond engine CU string (drivers/agents/tools/Arc) |
| PROC-08 | No prod PII/secrets to consumer AI |

---

## 6. Mapping to key-areas priorities

| Priority from key-areas doc | Tool coverage |
|-----------------------------|---------------|
| 1 Close public listeners; segment network | Partial auto (listeners/ports) + PROC-03 |
| 2 Kill shared DBA/sa; MFA + named/JIT | Partial auto + PROC-01/02 |
| 3 Force TLS + CA validation | Auto when readable + client TrustServerCertificate warning |
| 4 Least privilege; fix injection/authz | Roles/public/db_owner auto; **app injection out of scope** |
| 5 Separate immutable backups + proven restore | Cues + SoD auto; proof via PROC-04/05 |
| 6 TDE + selective Always Encrypted | Inventory / Info |
| 7 Off-host audit + owned alerts | Audit objects auto; shipping/alerts via PROC-06 |
| 8 AI/REST egress (2025) | Config + permissions + models |
| 9 Patch everything in the path | Version Info + PROC-07 |
| 10 Certificate lifecycle automation | Expiry tiers auto; renewal ops still manual |

---

## 7. Known limitations / false-confidence traps

1. **Force Encryption** often needs `xp_instance_regread` rights beyond least privilege → expect **NA** or Collection Errors; session `encrypt_option` is only supplemental.
2. **Empty evidence ≠ Pass** for backups/listeners (tool now fails/NA these); still review Collection Errors.
3. **Certificates/keys** are primarily from **master**; user-database certs/keys are incomplete.
4. **No public internet proof** from T-SQL alone — listeners show bind/port, not NSG/firewall posture.
5. **Immutable backup / MFA / JIT / Arc Defender** are not fully auto-scored.
6. **CU currency** is not compared to Microsoft’s latest build list.
7. **CIS Pass Rate** excludes NA and uses custom CheckIds — not an official CIS scorecard.
8. On SQL Server **2022+**, some DMVs may require `VIEW SERVER PERFORMANCE STATE` / `VIEW SERVER SECURITY STATE` in addition to classic `VIEW SERVER STATE`.

---

## 8. Operator checklist (run every assessment)

1. Confirm assessment login permissions (see `CreateAssessmentUser.sql`) and review **Collection Errors**.
2. Open **CIS Baseline** — remediate **Fail** first.
3. Review **TLS**: Force Encryption, Certificate, current session encrypt, and whether `-TrustServerCertificate` was used.
4. Review **TCP Listeners** + perform an external reachability/NSG test (PROC-03).
5. Review **Backup Encryption** + **Backup Operators**; attest immutable storage and restore drills (PROC-04/05).
6. Review **AI REST Egress** on 2022/2025; keep REST/AI off unless required; least-privilege EXECUTE.
7. Review identity findings: Mixed Mode, sa, BUILTIN admins, password policy, db_owner sprawl.
8. Complete Process Controls attestation (PROC-01..08) and retain evidence outside SQL.

---

## 9. Validation fixes applied (this branch)

| Issue | Resolution |
|-------|------------|
| `24_force_encryption.sql` relied on `dm_server_registry` for ForceEncryption/Certificate/HideInstance (usually absent) | Switched to `xp_instance_regread` + session encrypt_option + Tcp registry cues |
| No recent backups could CIS-Pass as “encrypted” | Missing history now Warning/Fail |
| Empty TCP listener inventory could CIS-Pass network checks | Now NA when inventory unavailable |
| Assessment grant script silent on Force Encryption limits | Documented in `CreateAssessmentUser.sql` |

---

## 10. Proposed solution (confirmed)

Keep the layered design:

1. **SQL collectors** → evidence sections  
2. **Finding engine** → severity + CheckId + CisRefs  
3. **CIS Baseline** → Pass/Fail/Warn/NA + pass rate  
4. **Process Controls** → explicit manual attestation for research-stack items  
5. **HTML / Excel / log** → auditable deliverables  

This matches the key-areas framing: **CIS §§1–7 engine checklist + five-layer operational stack + SQL Server 2025 AI/REST gates**, without claiming host/IdP/immutability controls are fully automated.

---

## 11. Follow-ups (optional)

- Map custom `CheckId`s to official CIS 2022/2025 recommendation numbers from the benchmark PDFs
- Per-database certificate/key crawl
- Optional host module (firewall, Schannel, service account privileges) behind an explicit switch
- Build-list lookup for CU/GDR currency
- Diff mode between two assessment runs
