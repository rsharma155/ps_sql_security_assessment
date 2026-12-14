# Key Areas for Securing Microsoft SQL Server 2022 and 2025

**Saved:** from CIS benchmarks, BFI research session, and SQL Server 2025 feature reference  
**Folder:** `D:\Mac_bak\SQL_Helps\Security_and_AI\`  
**Sources:**

| Source | Path |
| --- | --- |
| CIS SQL Server 2025 Benchmark v1.0.1 | `reserach_books\CIS_Microsoft_SQL_Server_2025_Benchmark_v1.0.1.pdf` |
| CIS SQL Server 2022 Benchmark v1.3.1 | `reserach_books\CIS_Microsoft_SQL_Server_2022_Benchmark_v1.3.1.pdf` |
| Research findings | `Research_Findings_Summary.md` |
| BFI 1-day session | `BFI_1Day_Database_Cybersecurity_Session.md` |
| SQL Server 2025 features (Bob Ward) | `reserach_books\bob the builder.pdf` |

**Framing:** Securing SQL Server **2022 and 2025** is largely the same CIS baseline, plus the research stack (identity, private network, validated TLS, immutable recovery, AI boundary). **2025** adds AI/REST egress, Entra managed identity, and stronger crypto/protocol defaults.

---

## 1. Installation, patching, and host role (CIS §1)

- Keep CUs/security updates current (engine, drivers, backup agents, admin tools).
- Prefer single-function DB hosts (don’t co-host unrelated roles).
- **2025 / Arc:** automated security patching where Arc is enabled.

---

## 2. Network exposure and surface area (CIS §2 + research)

- No public **1433/1434**; segment app→DB; host firewall / NSG.
- Disable unused features: Ad Hoc Distributed Queries, OLE Automation, Database Mail XPs, Remote Access, unnecessary CLR, Cross-DB Ownership Chaining, Scan for Startup Procs.
- Trustworthy OFF; unused protocols off; hide instance in prod; Browser only if needed.
- Disable/rename `sa`; no login named `sa`.
- Non-default ports help slightly; **reachability denial** matters more than port obscurity.

---

## 3. Authentication and authorization (CIS §3 + research identity layer)

- Prefer **Windows / Microsoft Entra** over mixed/SQL auth.
- Named admins; phishing-resistant MFA via IdP/PAM; JIT/time-boxed vendor access.
- No `BUILTIN\Administrators` / local groups as SQL logins; least-privilege service accounts (not local admin).
- Revoke guest CONNECT; drop orphaned users; tighten `public`; limit `sysadmin` / CONTROL SERVER.
- Apps never `sysadmin` / `db_owner`; separate app / ETL / reporting / backup / audit roles.
- **2025:** Entra + **managed identity** (inbound logins; outbound to Storage, Key Vault, AI); prefer MI over SAS/API keys.

---

## 4. Password policy (CIS §4) — where SQL auth remains

- `CHECK_POLICY` / `CHECK_EXPIRATION` / `MUST_CHANGE` for SQL logins.
- **2025:** stronger **PBKDF** password hashing; Linux custom password policy support.

---

## 5. Encryption in transit and at rest (CIS §7 + TLS research)

- **Transit:** Force encryption; CA cert with correct SAN; clients  
  `Encrypt=True; TrustServerCertificate=False`  
  (encryption ≠ certificate validation).
- Prefer **TLS 1.2+**; on 2022/2025 evaluate **TDS 8.0 / Strict** (TLS wraps handshake).
- **At rest:** TDE; encrypted backups; strong symmetric (≥ AES-128) / asymmetric (≥ 2048) keys.
- Selective **Always Encrypted** (enclaves where needed) for crown-jewel columns; DDM/RLS as complementary controls.
- Cert lifecycle: inventory, 60/30/15/7 expiry alerts, renewal, AG listener readiness.
- **2025:** broader TLS 1.3 / TDS 8.0 tool support; **OAEP** for RSA keys (dbcompat 170).

---

## 6. Auditing, logging, and detection (CIS §5 + research monitoring)

- Error log retention ≥ 12; Default Trace on; login auditing; SQL Audit for failed **and** successful logins.
- Ship audit **off-host** with forwarder heartbeat.
- Own a few high-signal alerts: privilege grants, export spikes, new linked server/Agent dump jobs, backup retention changes, MFA-bypass admin logins.
- **2025 / Arc:** Defender for SQL, Log Analytics, BPA where hybrid management is in scope.

---

## 7. Application and data-access hygiene (CIS §6 + research paths)

- Parameterized SQL; sanitize input; object/tenant authorization (Tenant A ≠ Tenant B).
- CLR assemblies SAFE only if CLR is required.
- Govern bulk export; register copies (BI, laptops, tickets, staging).

---

## 8. Backup, recovery, and ransomware resilience (research + Bob Ward availability)

- Separate backup admins from prod; immutable/WORM (e.g. immutable Azure Blob); encrypt backups; protect keys.
- Replicas/AGs ≠ DR alone; clean-room restore + CHECKDB + business recon.
- **2025:** backup to **immutable** Azure storage; MI for BACKUP TO URL; ZSTD; more backup types on secondaries.

---

## 9. SQL Server 2025–specific: AI, REST, and data egress (CIS 3.15 + Bob Ward Ch. 4–7)

Treat AI/REST as a new **loading-dock** door:

- `external rest endpoint enabled` / `external AI runtimes enabled` **off unless required**.
- Restrict **EXECUTE** on `sp_invoke_external_rest_endpoint` (CIS **3.15** — new vs 2022); require `EXECUTE ANY EXTERNAL ENDPOINT` only for trusted principals.
- `CREATE EXTERNAL MODEL`: least privilege; HTTPS-only model endpoints; prefer **managed identity** over API keys.
- Keep AI behind SQL security: RLS, TDE, DDM, auditing; ledger for chat/feedback where integrity matters.
- Policy: no prod PII/secrets in consumer AI; scoped AI identities (never DBA/`sa`); human approval for DDL / bulk export / grants; masked/synthetic data for AI-assisted dev.
- Fabric mirroring / CES / PolyBase: govern what leaves the estate and which identities can push data.

---

## 10. Hybrid / cloud control plane (Bob Ward Arc chapter)

- Azure Arc inventory, Policy, Defender, monitoring — only with clear ownership and least privilege on Arc/Entra objects.
- Managed identity for outbound Azure (AI, Storage, Key Vault, PolyBase, Fabric).
- Don’t confuse Arc features with local CIS hardening; use both.

---

## Priority order (from research, CIS-aligned)

1. Close public listeners; segment network  
2. Kill shared DBA/`sa`; MFA + named/JIT access  
3. Force TLS + CA validation (`TrustServerCertificate=False`)  
4. Least privilege for apps; fix injection/authz  
5. Separate immutable backups + proven restore  
6. TDE + selective Always Encrypted  
7. Off-host audit + few owned alerts  
8. AI/REST egress controls (especially **2025**)  
9. Patch everything in the path  
10. Certificate lifecycle automation  

---

## 2022 vs 2025 (what changes)

| Area | 2022 | 2025 |
| --- | --- | --- |
| CIS core §§1–7 | Same structure | Same + **3.15** REST endpoint EXECUTE limit |
| Protocol | TDS 8.0 / Strict available | Wider TLS 1.3 / TDS 8.0 support in tools/features |
| Identity | Entra via Arc | Entra + passwordless **managed identity** inbound/outbound |
| Crypto | TDE / AE / backup encryption | + PBKDF hashes, OAEP RSA, stronger password story |
| AI / egress | Limited / not CIS-focused | Vectors, external models, REST — must be gated |
| Recovery | Immutable targets via process/storage | First-class immutable Azure backup patterns + MI |

---

## CIS recommendation map (shared structure)

Both CIS Benchmarks organize controls as:

1. **Installation, Updates and Patches**
2. **Surface Area Reduction**
3. **Authentication and Authorization** *(2025 adds 3.15 for `sp_invoke_external_rest_endpoint`)*
4. **Password Policies**
5. **Auditing and Logging**
6. **Application Development**
7. **Encryption**
8. **Appendix:** Browser Service and audit/scan user guidance

---

## Recommended 5-layer operational stack (from research)

1. **Network** — private DB listener; no public 1433/RDP  
2. **Identity & PAM** — named admins; phishing-resistant MFA; JIT/time-boxed vendor access  
3. **Independent immutable backups** — separate admin identity; WORM/object lock; automated restore tests  
4. **Right-sized encryption** — TDE + validated TLS; selective Always Encrypted for crown-jewel columns  
5. **High-signal monitoring** — off-host audit + few owned alerts (export spikes, privilege grants, retention changes, forwarder heartbeat)

---

## Executive one-liner

**Assume stolen identity; close public doors; validate TLS; least privilege; immutable independent backups; few high-signal alerts; gate AI/REST egress on 2025; keep real data out of public AI — then prove it with reachability, cross-tenant, retention-denial, and restore drills.**

**Bottom line:** CIS §§1–7 are the engine checklist for both versions; the five-layer research stack is the operational frame; for **2025**, add explicit controls for **REST/AI egress**, **managed identity**, and **immutable cloud backup** so new features don’t become silent data doors.
