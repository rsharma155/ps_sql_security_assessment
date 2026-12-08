<#
.SYNOPSIS
    SQL Server security hardening assessment collector (HTML and Excel).

.DESCRIPTION
    Connects remotely with a least-privilege account (SQL or Windows auth) via
    built-in ADO.NET, collects security configuration / access / encryption /
    certificate / TLS-adjacent / Agent evidence, evaluates findings, and writes
    HTML and/or Excel reports plus an audit log.

    Pattern and reporting style aligned with ps_report_collector
    (Invoke-SqlInitialAssessment), focused on security P0 checks from
    initial_requirement.md.

.PARAMETER ServerIP
    SQL Server host, named instance (host\instance), or host,port.
.PARAMETER Credential
    SQL login PSCredential. Omit with -WindowsAuthentication for integrated auth.
.PARAMETER WindowsAuthentication
    Use current Windows identity instead of SQL authentication.
.PARAMETER OutputPath
    Output directory. Defaults to .\output beside this script.
.PARAMETER Database
    Optional comma-separated user database list. Empty = all ONLINE user databases.
.PARAMETER OutputFormat
    Html | Excel | Both (default Both). Alias: -o
.PARAMETER ExportExcel
    With Html OutputFormat, behaves as Both.
.PARAMETER Encrypt
    Set Encrypt=true on the SQL connection.
.PARAMETER TrustServerCertificate
    Trust server certificate (useful for lab / self-signed TLS).
.PARAMETER OpenReport
    Open the primary report after generation.
.PARAMETER CertExpiryWarnDays
    Days before certificate expiry to raise a Warning (default 30).

.EXAMPLE
    $cred = Get-Credential -UserName SqlSecAssess
    .\Invoke-SqlSecurityAssessment.ps1 -ServerIP '192.168.1.100' -Credential $cred -OpenReport

.EXAMPLE
    .\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01\PROD' -WindowsAuthentication -o Both

.EXAMPLE
    $cred = Get-Credential
    .\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01,1433' -Credential $cred `
        -Database 'AppDB,ClaimsDB' -Encrypt -TrustServerCertificate
#>

#Requires -Version 5.1

[CmdletBinding(DefaultParameterSetName = 'SqlAuth')]
param(
    [Parameter(Mandatory, HelpMessage = 'SQL Server host, instance, or host,port')]
    [Alias('ServerInstance', 'SqlInstance')]
    [ValidateNotNullOrEmpty()]
    [string]$ServerIP,

    [Parameter(ParameterSetName = 'SqlAuth')]
    [Alias('SqlCredential')]
    [PSCredential]$Credential,

    [Parameter(ParameterSetName = 'WinAuth')]
    [switch]$WindowsAuthentication,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = (Join-Path $PSScriptRoot 'output'),

    [Parameter()]
    [Alias('DatabaseList')]
    [string]$Database,

    [Parameter()]
    [Alias('o')]
    [ValidateSet('Html', 'Excel', 'Both')]
    [string]$OutputFormat = 'Both',

    [Parameter()]
    [switch]$ExportExcel,

    [Parameter()]
    [switch]$Encrypt,

    [Parameter()]
    [switch]$TrustServerCertificate,

    [Parameter()]
    [switch]$OpenReport,

    [Parameter()]
    [ValidateRange(1, 365)]
    [int]$CertExpiryWarnDays = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PSCmdlet.ParameterSetName -eq 'SqlAuth' -and -not $WindowsAuthentication -and $null -eq $Credential) {
    throw "Provide -Credential for SQL authentication, or use -WindowsAuthentication."
}
$ResolvedOutputFormat = $OutputFormat
if ($ExportExcel -and $OutputFormat -eq 'Html') {
    $ResolvedOutputFormat = 'Both'
}
$WantHtml = $ResolvedOutputFormat -in @('Html', 'Both')
$WantExcel = $ResolvedOutputFormat -in @('Excel', 'Both')

#region ============================================================================
# INITIALIZATION
# =================================================================================

$ScriptVersion = '0.2.2'
$AssessmentSqlClientPath = Join-Path $PSScriptRoot 'AssessmentSqlClient.ps1'
if (-not (Test-Path -LiteralPath $AssessmentSqlClientPath)) {
    throw "SQL client helper not found: $AssessmentSqlClientPath"
}
. $AssessmentSqlClientPath

$SqlServer = $null
trap {
    Close-AssessmentSqlConnection -Connection $SqlServer
    throw $_
}

if (-not (Test-Path -LiteralPath $OutputPath)) {
    New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
}

$ReportTimestamp = Get-Date
$SafeServerName = $ServerIP -replace '[\\/:*?"<>|,]', '_'
$ReportBaseName = 'SQL_Security_Assessment_{0}_{1}' -f $SafeServerName, $ReportTimestamp.ToString('yyyyMMdd_HHmmss')
$ReportFilePath = Join-Path $OutputPath ($ReportBaseName + '.html')
$ExcelFilePath = Join-Path $OutputPath ($ReportBaseName + '.xlsx')
$LogFilePath = Join-Path $OutputPath ($ReportBaseName + '.log')

$CriticalIssues = [System.Collections.Generic.List[object]]::new()
$WarningIssues = [System.Collections.Generic.List[object]]::new()
$InformationItems = [System.Collections.Generic.List[object]]::new()
$CollectionErrors = [System.Collections.Generic.List[object]]::new()
$Sections = [ordered]@{}

$AssessmentSqlFiles = [ordered]@{
    InstanceInfo       = '01_instance_info.sql'
    SurfaceArea        = '02_surface_area.sql'
    Logins             = '03_logins.sql'
    ServerRoles        = '04_server_roles.sql'
    ServerPermissions  = '05_server_permissions.sql'
    Endpoints          = '06_endpoints.sql'
    LinkedServers      = '07_linked_servers.sql'
    EncryptionTde      = '08_encryption_tde.sql'
    Certificates       = '09_certificates.sql'
    AuditConfig        = '10_audit_config.sql'
    Services           = '11_services.sql'
    AgentJobs          = '12_agent_jobs.sql'
    Credentials        = '13_credentials.sql'
    DatabasePrincipals = '14_database_principals.sql'
    OrphanedUsers      = '15_orphaned_users.sql'
    DbRoleMembers      = '16_db_role_members.sql'
    AlwaysEncrypted    = '17_always_encrypted.sql'
}

function Write-AssessmentLog {
    [CmdletBinding()]
    param(
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Severity = 'INFO',
        [string]$Section = '',
        [string]$Database = '',
        [string]$Message = '',
        [AllowNull()][System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    try {
        $detail = $Message
        if ($null -ne $ErrorRecord) {
            $exception = $ErrorRecord.Exception
            $exceptionText = if ($null -ne $exception) { $exception.Message } else { [string]$ErrorRecord }
            $detail = if ([string]::IsNullOrWhiteSpace($Message)) { $exceptionText } else { "$Message :: $exceptionText" }
        }
        $detail = ($detail -replace '[\r\n]+', ' ').Trim()
        $line = '{0} | {1} | {2} | {3} | {4}' -f `
            (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $Severity.PadRight(5), $Section, $Database, $detail
        Add-Content -LiteralPath $LogFilePath -Value $line -Encoding UTF8
    }
    catch {
        Write-Verbose ("Log write skipped: {0}" -f $_.Exception.Message)
    }
}

function Get-AssessmentSql {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)

    if (-not $AssessmentSqlFiles.Contains($Name)) {
        throw "Unknown assessment SQL dependency '$Name'."
    }
    $sqlPath = Join-Path (Join-Path $PSScriptRoot 'sql_scripts') $AssessmentSqlFiles[$Name]
    if (-not (Test-Path -LiteralPath $sqlPath -PathType Leaf)) {
        throw "Required assessment SQL file is missing: '$sqlPath'."
    }
    $sql = Get-Content -Raw -LiteralPath $sqlPath
    if ([string]::IsNullOrWhiteSpace($sql)) {
        throw "Required assessment SQL file is empty: '$sqlPath'."
    }
    return $sql
}

function Add-Finding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Critical', 'Warning', 'Info')][string]$Severity,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Item,
        [Parameter(Mandatory)][string]$Detail,
        [string]$Recommendation = '',
        [string]$Why = '',
        [string]$FurtherReading = '',
        [string]$EvidenceSection = '',
        [AllowEmptyCollection()][string[]]$AffectedObjects = @()
    )

    $affected = @($AffectedObjects | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $finding = [PSCustomObject]@{
        Severity         = $Severity
        Category         = $Category
        Item             = $Item
        Detail           = $Detail
        Recommendation   = $Recommendation
        Why              = $Why
        FurtherReading   = $FurtherReading
        EvidenceSection  = $EvidenceSection
        AffectedObjects  = ($affected -join '; ')
        AffectedList     = $affected
    }
    switch ($Severity) {
        'Critical' { $CriticalIssues.Add($finding) }
        'Warning'  { $WarningIssues.Add($finding) }
        'Info'     { $InformationItems.Add($finding) }
    }
}

function Join-Affected {
    param([AllowEmptyCollection()][string[]]$Items, [int]$Max = 40)
    $clean = @($Items | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($clean.Count -eq 0) { return @() }
    if ($clean.Count -le $Max) { return $clean }
    $extra = $clean.Count - $Max
    return @($clean[0..($Max - 1)] + ("…and {0} more" -f $extra))
}

function Test-HasValue {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $false }
    if ($Value -is [string] -and [string]::IsNullOrWhiteSpace($Value)) { return $false }
    return $true
}

function Test-FlagOn {
    param([AllowNull()][object]$Value)
    if (-not (Test-HasValue $Value)) { return $false }
    if ($Value -is [bool]) { return [bool]$Value }
    $n = 0
    if ([int]::TryParse([string]$Value, [ref]$n)) { return $n -ne 0 }
    return $false
}

function ConvertTo-AssessmentDatabaseNameList {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return @() }
    $names = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    foreach ($part in ($Value -split ',')) {
        $trimmed = $part.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) {
            throw "Database list contains an empty name."
        }
        $key = $trimmed.ToUpperInvariant()
        if (-not $seen.ContainsKey($key)) {
            $seen[$key] = $true
            $names.Add($trimmed)
        }
    }
    return @($names)
}

function Invoke-AssessmentQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Query,
        [string]$Database = 'master',
        [int]$QueryTimeout = 180
    )

    Write-Host ("Collecting {0}..." -f $Name) -NoNewline
    try {
        $result = @(Invoke-AssessmentSqlQuery -Connection $SqlServer `
                -Database $Database -Query $Query -QueryTimeout $QueryTimeout)
        $Sections[$Name] = $result
        Write-Host ' DONE' -ForegroundColor Green
        Write-AssessmentLog -Severity INFO -Section $Name -Message ("Collected {0} row(s)." -f $result.Count)
        return $result
    }
    catch {
        $Sections[$Name] = @()
        $CollectionErrors.Add([PSCustomObject]@{ Section = $Name; Error = $_.Exception.Message })
        Write-AssessmentLog -Severity ERROR -Section $Name -Message 'Collector query failed.' -ErrorRecord $_
        Write-Host ' FAILED' -ForegroundColor Yellow
        return @()
    }
}

function Invoke-PerDatabaseAssessmentQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Query,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$DatabaseNames,
        [int]$QueryTimeout = 180
    )

    Write-Host ("Collecting {0}..." -f $Name) -NoNewline
    $collected = [System.Collections.Generic.List[object]]::new()
    foreach ($databaseName in $DatabaseNames) {
        try {
            $rows = @(Invoke-AssessmentSqlQuery -Connection $SqlServer -Database $databaseName `
                    -Query $Query -QueryTimeout $QueryTimeout)
            foreach ($row in $rows) { $collected.Add($row) }
        }
        catch {
            $CollectionErrors.Add([PSCustomObject]@{
                    Section = "$Name - $databaseName"
                    Error   = $_.Exception.Message
                })
            Write-AssessmentLog -Severity ERROR -Section $Name -Database $databaseName `
                -Message 'Per-database collector failed.' -ErrorRecord $_
        }
    }
    $result = @($collected)
    $Sections[$Name] = $result
    Write-Host ' DONE' -ForegroundColor Green
    Write-AssessmentLog -Severity INFO -Section $Name -Message ("Collected {0} row(s)." -f $result.Count)
    return $result
}

function ConvertTo-HtmlEncoded {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return 'N/A' }
    if ($Value -is [datetime]) { $Value = $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    elseif ($Value -is [bool]) { $Value = if ($Value) { '1' } else { '0' } }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-HtmlTable {
    [CmdletBinding()]
    param(
        [AllowNull()][object[]]$Data,
        [string]$TableId = ''
    )

    $rows = @(@($Data) | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) { return "<p class='no-data'>No data available.</p>" }
    $properties = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })
    $builder = [System.Text.StringBuilder]::new()
    [void]$builder.Append("<div class='table-wrap'><table id='$(ConvertTo-HtmlEncoded $TableId)' class='data-table'><thead><tr>")
    foreach ($property in $properties) {
        [void]$builder.Append("<th>$(ConvertTo-HtmlEncoded ($property -replace '_', ' '))</th>")
    }
    [void]$builder.Append('</tr></thead><tbody>')
    foreach ($row in $rows) {
        [void]$builder.Append('<tr>')
        foreach ($property in $properties) {
            $raw = $row.$property
            $text = ConvertTo-HtmlEncoded $raw
            $cls = if ((Test-HasValue $raw) -and [string]$raw -match '.{80,}') { " class='long-text'" } else { '' }
            [void]$builder.Append("<td$cls>$text</td>")
        }
        [void]$builder.Append('</tr>')
    }
    [void]$builder.Append('</tbody></table></div>')
    return $builder.ToString()
}

function ConvertTo-ExportObject {
    param([AllowNull()][object[]]$Data)
    foreach ($row in @($Data)) {
        if ($null -eq $row) { continue }
        $item = [ordered]@{}
        foreach ($property in $row.PSObject.Properties) {
            $item[$property.Name] = if ($property.Value -is [System.DBNull]) { $null } else { $property.Value }
        }
        [PSCustomObject]$item
    }
}

function Get-SafeWorksheetName {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][hashtable]$UsedNames
    )
    $clean = ($Name -replace "[:\\/\?\*\[\]']", ' ') -replace '\s+', ' '
    $clean = $clean.Trim()
    if (-not $clean) { $clean = 'Sheet' }
    if ($clean.Length -gt 31) { $clean = $clean.Substring(0, 31).Trim() }
    $candidate = $clean
    $suffix = 2
    while ($UsedNames.ContainsKey($candidate.ToLowerInvariant())) {
        $tail = "_$suffix"
        $candidate = $clean.Substring(0, [Math]::Min($clean.Length, 31 - $tail.Length)) + $tail
        $suffix++
    }
    $UsedNames[$candidate.ToLowerInvariant()] = $true
    return $candidate
}

function Get-SectionId {
    param([string]$Name)
    return (($Name.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-'))
}

# Validate SQL files exist early
foreach ($sqlDependency in $AssessmentSqlFiles.Keys) {
    [void](Get-AssessmentSql -Name $sqlDependency)
}

$authModeLabel = if ($WindowsAuthentication -or $null -eq $Credential) { 'WindowsAuthentication' } else { 'SqlAuthentication' }
Set-Content -LiteralPath $LogFilePath -Value @(
    '============================================================',
    ' SQL Server Security Assessment - execution log',
    '============================================================',
    ('Script version : {0}' -f $ScriptVersion),
    ('Server         : {0}' -f $ServerIP),
    ('Auth mode      : {0}' -f $authModeLabel),
    ('Output format  : {0}' -f $ResolvedOutputFormat),
    ('Started        : {0}' -f $ReportTimestamp.ToString('yyyy-MM-dd HH:mm:ss')),
    'Credential      : [redacted]',
    '============================================================'
) -Encoding UTF8

Write-Host "Connecting to $ServerIP ($authModeLabel)..." -ForegroundColor Cyan
$connectParams = @{
    ServerInstance         = $ServerIP
    Database               = 'master'
    Encrypt                = $Encrypt
    TrustServerCertificate = $TrustServerCertificate
}
if ($WindowsAuthentication -or $null -eq $Credential) {
    $connectParams['WindowsAuthentication'] = $true
}
else {
    $connectParams['Credential'] = $Credential
}
$SqlServer = Connect-AssessmentSqlInstance @connectParams
Write-AssessmentLog -Severity INFO -Section 'Connection' -Message 'Connected successfully.'
Write-Host 'Connected.' -ForegroundColor Green

#endregion

#region ============================================================================
# COLLECTION
# =================================================================================

$requestedDatabases = @(ConvertTo-AssessmentDatabaseNameList -Value $Database)

$onlineDatabases = @(Invoke-AssessmentSqlQuery -Connection $SqlServer -Database 'master' -Query @"
SELECT name
FROM sys.databases
WHERE state_desc = 'ONLINE'
  AND database_id > 4
  AND ISNULL(is_read_only, 0) = 0
ORDER BY name;
"@ | ForEach-Object { $_.name })

if ($requestedDatabases.Count -gt 0) {
    $missing = @($requestedDatabases | Where-Object { $_ -notin $onlineDatabases })
    if ($missing.Count -gt 0) {
        throw ("Requested database(s) not ONLINE/accessible user DB(s): {0}" -f ($missing -join ', '))
    }
    $TargetDatabases = $requestedDatabases
}
else {
    $TargetDatabases = $onlineDatabases
}
$DatabaseScopeLabel = if ($requestedDatabases.Count -gt 0) {
    $requestedDatabases -join ', '
}
else {
    'All online user databases'
}

Write-AssessmentLog -Severity INFO -Section 'Scope' -Message ("Databases in scope: {0}" -f ($TargetDatabases -join ', '))

[void](Invoke-AssessmentQuery -Name 'Instance Info' -Query (Get-AssessmentSql -Name InstanceInfo))
[void](Invoke-AssessmentQuery -Name 'Surface Area' -Query (Get-AssessmentSql -Name SurfaceArea))
[void](Invoke-AssessmentQuery -Name 'Logins' -Query (Get-AssessmentSql -Name Logins))
[void](Invoke-AssessmentQuery -Name 'Server Role Membership' -Query (Get-AssessmentSql -Name ServerRoles))
[void](Invoke-AssessmentQuery -Name 'Server Permissions' -Query (Get-AssessmentSql -Name ServerPermissions))
[void](Invoke-AssessmentQuery -Name 'Endpoints' -Query (Get-AssessmentSql -Name Endpoints))
[void](Invoke-AssessmentQuery -Name 'Linked Servers' -Query (Get-AssessmentSql -Name LinkedServers))
[void](Invoke-AssessmentQuery -Name 'Encryption and TDE' -Query (Get-AssessmentSql -Name EncryptionTde))
[void](Invoke-AssessmentQuery -Name 'Certificates' -Query (Get-AssessmentSql -Name Certificates))
[void](Invoke-AssessmentQuery -Name 'Audit Configuration' -Query (Get-AssessmentSql -Name AuditConfig))
[void](Invoke-AssessmentQuery -Name 'SQL Services' -Query (Get-AssessmentSql -Name Services))
[void](Invoke-AssessmentQuery -Name 'Agent Jobs' -Query (Get-AssessmentSql -Name AgentJobs) -Database 'msdb')
[void](Invoke-AssessmentQuery -Name 'Credentials' -Query (Get-AssessmentSql -Name Credentials))
[void](Invoke-PerDatabaseAssessmentQuery -Name 'Database Principals' -Query (Get-AssessmentSql -Name DatabasePrincipals) -DatabaseNames $TargetDatabases)
[void](Invoke-PerDatabaseAssessmentQuery -Name 'Orphaned Users' -Query (Get-AssessmentSql -Name OrphanedUsers) -DatabaseNames $TargetDatabases)
[void](Invoke-PerDatabaseAssessmentQuery -Name 'Database Role Members' -Query (Get-AssessmentSql -Name DbRoleMembers) -DatabaseNames $TargetDatabases)
[void](Invoke-PerDatabaseAssessmentQuery -Name 'Always Encrypted' -Query (Get-AssessmentSql -Name AlwaysEncrypted) -DatabaseNames $TargetDatabases)

#endregion

#region ============================================================================
# FINDINGS ANALYSIS
# =================================================================================

Write-Host 'Analyzing findings...' -ForegroundColor Cyan

$Doc = @{
    XpCmdshell     = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option'
    OleAutomation  = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/ole-automation-procedures-server-configuration-option'
    AdHoc          = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/ad-hoc-distributed-queries-server-configuration-option'
    Clr            = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/clr-enabled-server-configuration-option'
    Chaining       = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/cross-db-ownership-chaining-server-configuration-option'
    ExternalScripts = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/external-scripts-enabled-server-configuration-option'
    AuthMode       = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/change-server-authentication-mode'
    ServerRoles    = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/server-level-roles'
    Trustworthy    = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/trustworthy-database-property'
    Tde            = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/transparent-data-encryption'
    Certificates   = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/sql-server-certificates-and-asymmetric-keys'
    Audit          = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/auditing/sql-server-audit-database-engine'
    Orphans        = 'https://learn.microsoft.com/en-us/sql/sql-server/failover-clusters/troubleshoot-orphaned-users-sql-server'
    Principals     = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/principals-database-engine'
    LinkedServers  = 'https://learn.microsoft.com/en-us/sql/relational-databases/linked-servers/linked-servers-database-engine'
    Endpoints      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-database-engine-instances-sql-server'
    AgentJobs      = 'https://learn.microsoft.com/en-us/sql/ssms/agent/sql-server-agent'
    PasswordPolicy = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/password-policy'
    SurfaceArea    = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/surface-area-configuration'
    Builds         = 'https://learn.microsoft.com/en-us/lifecycle/products/sql-server'
}

$instance = @($Sections['Instance Info'] | Select-Object -First 1)
if ($null -ne $instance) {
    if (Test-FlagOn $instance.WindowsAuthOnly) {
        Add-Finding -Severity Info -Category 'Authentication' -Item 'Windows Authentication Only' `
            -Detail 'SERVERPROPERTY IsIntegratedSecurityOnly = 1 (Windows auth only).' `
            -Why 'Info because this is the preferred authentication posture for domain environments; recorded for inventory.' `
            -Recommendation 'Keep Windows Authentication Only unless Mixed Mode is explicitly required.' `
            -FurtherReading $Doc.AuthMode -EvidenceSection 'Instance Info'
    }
    else {
        Add-Finding -Severity Warning -Category 'Authentication' -Item 'Mixed Mode Authentication' `
            -Detail 'SQL Server is not Windows-authentication-only (Mixed Mode likely enabled).' `
            -Why 'Warning because Mixed Mode allows SQL logins, which expands credential-stuffing and weak-password attack surface compared with Windows-only auth.' `
            -Recommendation 'Prefer Windows auth; if Mixed Mode is required, enforce password policy on all SQL logins and audit sa usage.' `
            -FurtherReading $Doc.AuthMode -EvidenceSection 'Instance Info'
    }
    if (Test-HasValue $instance.ProductVersion) {
        Add-Finding -Severity Info -Category 'Patch Posture' -Item 'Product Version' `
            -Detail ("Version={0}; Level={1}; Update={2}; Edition={3}" -f `
                $instance.ProductVersion, $instance.ProductLevel, $instance.ProductUpdateLevel, $instance.Edition) `
            -Why 'Info to document the exact build under review so patch currency can be verified against Microsoft guidance.' `
            -Recommendation 'Confirm CU/GDR is current against Microsoft build guidance.' `
            -FurtherReading $Doc.Builds -EvidenceSection 'Instance Info' `
            -AffectedObjects @("$($instance.ProductVersion) / $($instance.Edition)")
    }
}

foreach ($cfg in @($Sections['Surface Area'])) {
    $name = [string]$cfg.ConfigurationName
    $inUse = $cfg.ValueInUse
    switch ($name) {
        'xp_cmdshell' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Critical -Category 'Surface Area' -Item 'xp_cmdshell enabled' `
                    -Detail 'xp_cmdshell is enabled (value_in_use=1).' `
                    -Why 'Critical because xp_cmdshell lets privileged T-SQL sessions execute operating-system commands, which is a high-impact remote code execution / lateral-movement path.' `
                    -Recommendation 'Disable xp_cmdshell unless there is a documented, tightly controlled requirement.' `
                    -FurtherReading $Doc.XpCmdshell -EvidenceSection 'Surface Area'
            }
        }
        'Ole Automation Procedures' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Critical -Category 'Surface Area' -Item 'OLE Automation enabled' `
                    -Detail 'Ole Automation Procedures is enabled.' `
                    -Why 'Critical because OLE Automation can instantiate COM objects from SQL and is a classic privilege-escalation / host-interaction surface.' `
                    -Recommendation 'Disable OLE Automation Procedures.' `
                    -FurtherReading $Doc.OleAutomation -EvidenceSection 'Surface Area'
            }
        }
        'Ad Hoc Distributed Queries' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'Ad Hoc Distributed Queries enabled' `
                    -Detail 'Ad Hoc Distributed Queries is enabled (OPENROWSET/OPENDATASOURCE risk).' `
                    -Why 'Warning because OPENROWSET/OPENDATASOURCE can reach arbitrary remote data sources without a controlled linked-server definition.' `
                    -Recommendation 'Disable unless required; prefer linked servers with least privilege.' `
                    -FurtherReading $Doc.AdHoc -EvidenceSection 'Surface Area'
            }
        }
        'clr enabled' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'CLR enabled' `
                    -Detail 'clr enabled = 1.' `
                    -Why 'Warning because CLR widens the attack surface with .NET assemblies inside the engine; unused CLR should stay off.' `
                    -Recommendation 'Disable CLR if unused; ensure clr strict security is on when CLR is required.' `
                    -FurtherReading $Doc.Clr -EvidenceSection 'Surface Area'
            }
        }
        'cross db ownership chaining' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'Cross DB ownership chaining' `
                    -Detail 'Server-level cross db ownership chaining is enabled.' `
                    -Why 'Warning because server-wide ownership chaining can unintentionally allow privilege paths across databases.' `
                    -Recommendation 'Disable server-level chaining; enable only per database when justified.' `
                    -FurtherReading $Doc.Chaining -EvidenceSection 'Surface Area'
            }
        }
        'external scripts enabled' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'External scripts enabled' `
                    -Detail 'external scripts enabled = 1 (R/Python/Java).' `
                    -Why 'Warning because external script runtimes increase host execution surface beyond T-SQL.' `
                    -Recommendation 'Disable if unused; restrict who can execute external scripts.' `
                    -FurtherReading $Doc.ExternalScripts -EvidenceSection 'Surface Area'
            }
        }
        'scan for startup procs' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'Scan for startup procs' `
                    -Detail 'scan for startup procs is enabled.' `
                    -Why 'Warning because startup procedures run automatically at service start and are a persistence technique if abused.' `
                    -Recommendation 'Disable unless startup procedures are intentionally used and reviewed.' `
                    -FurtherReading $Doc.SurfaceArea -EvidenceSection 'Surface Area'
            }
        }
        'default trace enabled' {
            if (-not (Test-FlagOn $inUse)) {
                Add-Finding -Severity Warning -Category 'Auditing' -Item 'Default trace disabled' `
                    -Detail 'default trace enabled = 0.' `
                    -Why 'Warning because disabling the default trace removes a low-overhead forensic breadcrumb trail unless replaced by Audit/XE.' `
                    -Recommendation 'Enable default trace or ensure equivalent Extended Events / Audit coverage.' `
                    -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration'
            }
        }
        'Database Mail XPs' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Info -Category 'Surface Area' -Item 'Database Mail XPs enabled' `
                    -Detail 'Database Mail XPs is enabled.' `
                    -Why 'Info because Database Mail is often legitimate, but SMTP profiles can still be abused for data exfiltration if misconfigured.' `
                    -Recommendation 'Confirm profiles/accounts are locked down and still required.' `
                    -FurtherReading $Doc.SurfaceArea -EvidenceSection 'Surface Area'
            }
        }
    }
}

$sysadmins = @($Sections['Server Role Membership'] | Where-Object { $_.RoleName -eq 'sysadmin' })
if ($sysadmins.Count -gt 0) {
    $sysadminNames = @(Join-Affected ($sysadmins | ForEach-Object { [string]$_.MemberName }))
    Add-Finding -Severity Warning -Category 'Privileges' -Item 'sysadmin membership' `
        -Detail ("{0} principal(s) in sysadmin." -f $sysadmins.Count) `
        -Why 'Warning because every sysadmin member has unrestricted control of the instance; membership should be minimal and intentional.' `
        -Recommendation 'Reduce sysadmin membership to break-glass / DBA accounts only; use least-privilege roles elsewhere.' `
        -FurtherReading $Doc.ServerRoles -EvidenceSection 'Server Role Membership' `
        -AffectedObjects $sysadminNames
}

foreach ($login in @($Sections['Logins'])) {
    if ((Test-FlagOn $login.IsSa) -and -not (Test-FlagOn $login.IsDisabled)) {
        Add-Finding -Severity Warning -Category 'Authentication' -Item 'sa login enabled' `
            -Detail 'The sa login exists and is not disabled.' `
            -Why 'Warning because the well-known sa principal is a frequent brute-force target when Mixed Mode is enabled.' `
            -Recommendation 'Disable sa (or rename + disable) when Windows auth / other admin logins are available.' `
            -FurtherReading $Doc.AuthMode -EvidenceSection 'Logins' `
            -AffectedObjects @('sa')
    }
    if ((Test-FlagOn $login.WeakPolicyFlag) -and -not (Test-FlagOn $login.IsDisabled)) {
        Add-Finding -Severity Warning -Category 'Authentication' -Item 'SQL login without password policy' `
            -Detail ("Login '{0}' has CHECK_POLICY off." -f $login.LoginName) `
            -Why 'Warning because CHECK_POLICY off allows weak or non-expiring SQL passwords that are easier to compromise.' `
            -Recommendation 'Enable CHECK_POLICY (and CHECK_EXPIRATION where appropriate) for SQL logins.' `
            -FurtherReading $Doc.PasswordPolicy -EvidenceSection 'Logins' `
            -AffectedObjects @([string]$login.LoginName)
    }
    if ((Test-FlagOn $login.IsSysadmin) -and ($login.LoginType -eq 'SQL_LOGIN') -and -not (Test-FlagOn $login.IsDisabled) -and -not (Test-FlagOn $login.IsSa)) {
        Add-Finding -Severity Warning -Category 'Privileges' -Item 'SQL login in sysadmin' `
            -Detail ("SQL login '{0}' is a member of sysadmin." -f $login.LoginName) `
            -Why 'Warning because a standing SQL-authenticated sysadmin combines password-based auth with full instance control.' `
            -Recommendation 'Prefer Windows group-based DBA access; avoid standing SQL sysadmin logins.' `
            -FurtherReading $Doc.ServerRoles -EvidenceSection 'Logins' `
            -AffectedObjects @([string]$login.LoginName)
    }
}

foreach ($db in @($Sections['Encryption and TDE'])) {
    if ((Test-FlagOn $db.Trustworthy) -and $db.DatabaseName -notin @('msdb')) {
        $owner = if (Test-HasValue $db.OwnerLoginName) { [string]$db.OwnerLoginName } else { '(unknown owner)' }
        Add-Finding -Severity Critical -Category 'Database Security' -Item 'TRUSTWORTHY enabled' `
            -Detail ("Database '{0}' has TRUSTWORTHY ON (owner={1})." -f $db.DatabaseName, $owner) `
            -Why 'Critical because TRUSTWORTHY combined with a privileged database owner can escalate into server-level privileges via ownership chaining / impersonation patterns.' `
            -Recommendation 'Disable TRUSTWORTHY unless a documented elevation scenario requires it; review owner privileges.' `
            -FurtherReading $Doc.Trustworthy -EvidenceSection 'Encryption and TDE' `
            -AffectedObjects @("DB:$($db.DatabaseName)", "Owner:$owner")
    }
    if ($db.DatabaseId -gt 4 -and -not (Test-FlagOn $db.TdeEnabled)) {
        Add-Finding -Severity Info -Category 'Encryption' -Item 'TDE not enabled' `
            -Detail ("User database '{0}' is not encrypted with TDE." -f $db.DatabaseName) `
            -Why 'Info because absence of TDE is not always a defect (other encryption may exist), but sensitive databases should encrypt data at rest.' `
            -Recommendation 'Enable TDE (or equivalent) for databases with sensitive data at rest.' `
            -FurtherReading $Doc.Tde -EvidenceSection 'Encryption and TDE' `
            -AffectedObjects @("DB:$($db.DatabaseName)")
    }
    if ((Test-FlagOn $db.DbChaining) -and $db.DatabaseId -gt 4) {
        Add-Finding -Severity Warning -Category 'Database Security' -Item 'DB ownership chaining on' `
            -Detail ("Database '{0}' has DB_CHAINING ON." -f $db.DatabaseName) `
            -Why 'Warning because database-level ownership chaining can hide cross-object permission checks inside the database boundary.' `
            -Recommendation 'Disable DB_CHAINING unless intentionally used between trusted databases.' `
            -FurtherReading $Doc.Chaining -EvidenceSection 'Encryption and TDE' `
            -AffectedObjects @("DB:$($db.DatabaseName)")
    }
}

foreach ($cert in @($Sections['Certificates'])) {
    $status = [string]$cert.ExpiryStatus
    $certLabel = "{0}:{1}" -f $cert.ObjectType, $cert.ObjectName
    if ($status -eq 'Expired') {
        Add-Finding -Severity Critical -Category 'Certificates' -Item 'Certificate expired' `
            -Detail ("{0} '{1}' expired on {2}." -f $cert.ObjectType, $cert.ObjectName, $cert.ExpiryDate) `
            -Why 'Critical because expired certificates can break TDE/backup/endpoint encryption or force insecure fallbacks.' `
            -Recommendation 'Rotate/replace the certificate and update dependents (TDE, mirroring, endpoints, etc.).' `
            -FurtherReading $Doc.Certificates -EvidenceSection 'Certificates' `
            -AffectedObjects @($certLabel)
    }
    elseif ($status -eq 'ExpiringSoon' -or (
            (Test-HasValue $cert.DaysUntilExpiry) -and [int]$cert.DaysUntilExpiry -le $CertExpiryWarnDays -and [int]$cert.DaysUntilExpiry -ge 0)) {
        Add-Finding -Severity Warning -Category 'Certificates' -Item 'Certificate expiring soon' `
            -Detail ("{0} '{1}' expires in {2} day(s) ({3})." -f $cert.ObjectType, $cert.ObjectName, $cert.DaysUntilExpiry, $cert.ExpiryDate) `
            -Why 'Warning because certificate expiry is imminent and rotation usually requires coordinated downtime or key-management steps.' `
            -Recommendation 'Plan certificate rotation before expiry.' `
            -FurtherReading $Doc.Certificates -EvidenceSection 'Certificates' `
            -AffectedObjects @($certLabel)
    }
}

$linked = @($Sections['Linked Servers'])
if ($linked.Count -gt 0) {
    $rpcOut = @($linked | Where-Object { Test-FlagOn $_.IsRpcOutEnabled })
    if ($rpcOut.Count -gt 0) {
        $rpcNames = @(Join-Affected ($rpcOut | ForEach-Object {
                    $remote = if (Test-HasValue $_.RemoteLoginName) { $_.RemoteLoginName } else { '(mapped login)' }
                    $local = if (Test-HasValue $_.LocalLoginName) { $_.LocalLoginName } else { '(all local)' }
                    "{0} [local={1}; remote={2}]" -f $_.LinkedServerName, $local, $remote
                }))
        Add-Finding -Severity Warning -Category 'Network' -Item 'Linked server RPC Out enabled' `
            -Detail ("Linked server mapping(s) with RPC Out enabled: {0}" -f $rpcOut.Count) `
            -Why 'Warning because RPC Out allows remote procedure execution through the linked server and can become a lateral-movement path.' `
            -Recommendation 'Disable RPC Out unless required; use constrained remote credentials.' `
            -FurtherReading $Doc.LinkedServers -EvidenceSection 'Linked Servers' `
            -AffectedObjects $rpcNames
    }
    else {
        $lsNames = @(Join-Affected ($linked | Select-Object -ExpandProperty LinkedServerName -Unique))
        Add-Finding -Severity Info -Category 'Network' -Item 'Linked servers present' `
            -Detail ("{0} linked server mapping row(s) found." -f $linked.Count) `
            -Why 'Info to inventory connected remote sources even when RPC Out is off.' `
            -Recommendation 'Review providers, remote logins, and data access flags.' `
            -FurtherReading $Doc.LinkedServers -EvidenceSection 'Linked Servers' `
            -AffectedObjects $lsNames
    }
}

$orphans = @($Sections['Orphaned Users'])
if ($orphans.Count -gt 0) {
    $orphanNames = @(Join-Affected ($orphans | ForEach-Object { "{0} @ {1}" -f $_.UserName, $_.DatabaseName }))
    Add-Finding -Severity Warning -Category 'Access Control' -Item 'Orphaned database users' `
        -Detail ("{0} orphaned user(s) across assessed databases." -f $orphans.Count) `
        -Why 'Warning because orphaned users indicate broken SID mappings; they create confusion during restores and can hide stale access intent.' `
        -Recommendation 'Remap with ALTER USER ... WITH LOGIN, or drop unused orphaned users.' `
        -FurtherReading $Doc.Orphans -EvidenceSection 'Orphaned Users' `
        -AffectedObjects $orphanNames
}

$guestEnabled = @($Sections['Database Principals'] | Where-Object { $_.PrincipalName -eq 'guest' -and (Test-FlagOn $_.GuestHasConnect) })
foreach ($g in $guestEnabled) {
    if ($g.DatabaseName -notin @('master', 'tempdb', 'msdb')) {
        Add-Finding -Severity Warning -Category 'Access Control' -Item 'guest CONNECT enabled' `
            -Detail ("guest has CONNECT in database '{0}'." -f $g.DatabaseName) `
            -Why 'Warning because an enabled guest user lets any login with database visibility connect without an explicit user mapping.' `
            -Recommendation 'REVOKE CONNECT FROM guest in user databases.' `
            -FurtherReading $Doc.Principals -EvidenceSection 'Database Principals' `
            -AffectedObjects @("guest @ $($g.DatabaseName)")
    }
}

$auditRows = @($Sections['Audit Configuration'])
$serverAudits = @($auditRows | Where-Object { $_.AuditObjectType -eq 'ServerAudit' })
if ($serverAudits.Count -eq 0) {
    Add-Finding -Severity Warning -Category 'Auditing' -Item 'No SQL Server Audit configured' `
        -Detail 'No rows returned for sys.server_audits (or collector lacked permission).' `
        -Why 'Warning because without SQL Audit (or equivalent), privilege changes and sensitive access may go undetected.' `
        -Recommendation 'Configure SQL Server Audit for logins, permission changes, and sensitive access.' `
        -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration'
}
else {
    $disabledAudits = @($serverAudits | Where-Object { -not (Test-FlagOn $_.IsEnabled) })
    if ($disabledAudits.Count -gt 0 -and $disabledAudits.Count -eq $serverAudits.Count) {
        $auditNames = @(Join-Affected ($serverAudits | ForEach-Object { [string]$_.AuditName }))
        Add-Finding -Severity Warning -Category 'Auditing' -Item 'SQL Server Audit present but disabled' `
            -Detail ("{0} server audit object(s) found; none enabled." -f $serverAudits.Count) `
            -Why 'Warning because audit objects that exist but are disabled provide no detection value.' `
            -Recommendation 'Enable at least one server audit and matching audit specification.' `
            -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration' `
            -AffectedObjects $auditNames
    }
}
$c2 = @($auditRows | Where-Object { $_.AuditObjectType -eq 'C2AuditMode' -and (Test-FlagOn $_.IsEnabled) } | Select-Object -First 1)
if ($null -ne $c2) {
    Add-Finding -Severity Info -Category 'Auditing' -Item 'C2 audit mode enabled' `
        -Detail 'c2 audit mode is enabled (legacy, high overhead).' `
        -Why 'Info because C2 is legacy and expensive; modern deployments should prefer SQL Server Audit / Extended Events.' `
        -Recommendation 'Prefer SQL Server Audit / Extended Events over C2 audit mode.' `
        -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration'
}

$externalJobs = @($Sections['Agent Jobs'] | Where-Object { Test-FlagOn $_.IsExternalStep })
if ($externalJobs.Count -gt 0) {
    $jobActors = @(Join-Affected ($externalJobs | ForEach-Object {
                "Job:$($_.JobName) | Owner:$($_.OwnerLogin) | Step:$($_.StepName) ($($_.Subsystem))"
            }))
    Add-Finding -Severity Warning -Category 'Agent' -Item 'External Agent job steps' `
        -Detail ("{0} CmdExec/PowerShell/ActiveScripting step(s) found." -f $externalJobs.Count) `
        -Why 'Warning because external job steps run outside the engine (shell/PowerShell) and inherit the job owner/proxy identity.' `
        -Recommendation 'Review job owners, proxy accounts, and command content; avoid sysadmin-owned CmdExec where possible.' `
        -FurtherReading $Doc.AgentJobs -EvidenceSection 'Agent Jobs' `
        -AffectedObjects $jobActors
}
$sysadminOwnedJobRows = @($Sections['Agent Jobs'] | Where-Object { Test-FlagOn $_.OwnerIsSysadmin })
$sysadminJobs = @($sysadminOwnedJobRows | Select-Object -ExpandProperty JobName -Unique)
if ($sysadminJobs.Count -gt 0) {
    $jobOwnerLabels = @(Join-Affected ($sysadminOwnedJobRows | ForEach-Object {
                "{0} (owner={1})" -f $_.JobName, $_.OwnerLogin
            } | Select-Object -Unique))
    Add-Finding -Severity Info -Category 'Agent' -Item 'Jobs owned by sysadmin' `
        -Detail ("{0} job(s) owned by a sysadmin principal." -f $sysadminJobs.Count) `
        -Why 'Info because sysadmin-owned jobs are common, but they broaden blast radius if a job step is compromised.' `
        -Recommendation 'Prefer least-privilege job owners with proxies for elevated steps.' `
        -FurtherReading $Doc.AgentJobs -EvidenceSection 'Agent Jobs' `
        -AffectedObjects $jobOwnerLabels
}

foreach ($ep in @($Sections['Endpoints'])) {
    if ($ep.EndpointType -match 'DATABASE_MIRRORING|Service_Broker|SERVICE_BROKER' -or $ep.EndpointType -eq 'DATABASE_MIRRORING') {
        if ([string]$ep.EncryptionState -eq 'Disabled') {
            Add-Finding -Severity Warning -Category 'TLS / Endpoints' -Item 'Endpoint encryption disabled' `
                -Detail ("Endpoint '{0}' ({1}) has encryption disabled." -f $ep.EndpointName, $ep.EndpointType) `
                -Why 'Warning because unencrypted database-mirroring / Service Broker traffic can expose credentials and data in transit.' `
                -Recommendation 'Enable encryption on mirroring / Service Broker / AG endpoints.' `
                -FurtherReading $Doc.Endpoints -EvidenceSection 'Endpoints' `
                -AffectedObjects @([string]$ep.EndpointName)
        }
    }
}

# Security score: start 100, subtract by severity
$score = 100
$score -= [Math]::Min(60, $CriticalIssues.Count * 15)
$score -= [Math]::Min(30, $WarningIssues.Count * 3)
$score -= [Math]::Min(10, $CollectionErrors.Count * 2)
if ($score -lt 0) { $score = 0 }
$healthClass = if ($score -ge 85) { 'good' } elseif ($score -ge 65) { 'warn' } else { 'bad' }
$healthLabel = switch ($healthClass) {
    'good' { 'Hardened / Acceptable' }
    'warn' { 'Needs Attention' }
    default { 'High Risk' }
}

$allFindings = @($CriticalIssues + $WarningIssues + $InformationItems)
$categoryGroups = @($allFindings | Where-Object { $_.Severity -in @('Critical', 'Warning') } |
        Group-Object Category | Sort-Object Count -Descending |
        ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Count = $_.Count } })

Write-Host ("Findings: Critical={0} Warning={1} Info={2} | Score={3}" -f `
        $CriticalIssues.Count, $WarningIssues.Count, $InformationItems.Count, $score) -ForegroundColor Cyan
Write-AssessmentLog -Severity INFO -Section 'Analysis' -Message ("Score={0}; Critical={1}; Warning={2}; Info={3}" -f `
        $score, $CriticalIssues.Count, $WarningIssues.Count, $InformationItems.Count)

#endregion

#region ============================================================================
# HTML REPORT
# =================================================================================

function ConvertTo-FindingCardsHtml {
    param([AllowEmptyCollection()][object[]]$Findings)

    if (@($Findings).Count -eq 0) {
        return "<p class='good-text'>No findings in this view.</p>"
    }

    $sb = [System.Text.StringBuilder]::new()
    $index = 0
    foreach ($f in @($Findings)) {
        $index++
        $sevClass = switch ($f.Severity) {
            'Critical' { 'sev-critical' }
            'Warning'  { 'sev-warning' }
            default    { 'sev-info' }
        }
        $evidenceId = if (Test-HasValue $f.EvidenceSection) { Get-SectionId ([string]$f.EvidenceSection) } else { '' }
        $affectedHtml = ''
        $affectedItems = @($f.AffectedList)
        if ($affectedItems.Count -gt 0) {
            $chips = ($affectedItems | ForEach-Object { "<li>$(ConvertTo-HtmlEncoded $_)</li>" }) -join ''
            $affectedHtml = "<div class='finding-block'><div class='finding-label'>Affected users / objects</div><ul class='affected-list'>$chips</ul></div>"
        }
        $readingHtml = ''
        if (Test-HasValue $f.FurtherReading) {
            $url = [string]$f.FurtherReading
            $readingHtml = "<div class='finding-block'><div class='finding-label'>Further reading</div><a class='reading-link' href='$(ConvertTo-HtmlEncoded $url)' target='_blank' rel='noopener noreferrer'>$(ConvertTo-HtmlEncoded $url)</a></div>"
        }
        $drillHtml = ''
        if ($evidenceId) {
            $drillHtml = "<button type='button' class='drill-btn' data-target='$evidenceId'>Open evidence: $(ConvertTo-HtmlEncoded $f.EvidenceSection)</button>"
        }

        [void]$sb.Append(@"
<article class='finding-card $sevClass' data-severity='$(ConvertTo-HtmlEncoded $f.Severity)'>
  <div class='finding-head'>
    <span class='sev-pill'>$([System.Net.WebUtility]::HtmlEncode([string]$f.Severity))</span>
    <span class='finding-cat'>$([System.Net.WebUtility]::HtmlEncode([string]$f.Category))</span>
    <h3>$([System.Net.WebUtility]::HtmlEncode([string]$f.Item))</h3>
  </div>
  <p class='finding-detail'>$([System.Net.WebUtility]::HtmlEncode([string]$f.Detail))</p>
  <div class='finding-block'><div class='finding-label'>Why this severity</div><p>$([System.Net.WebUtility]::HtmlEncode([string]$f.Why))</p></div>
  $affectedHtml
  <div class='finding-block'><div class='finding-label'>Recommendation</div><p>$([System.Net.WebUtility]::HtmlEncode([string]$f.Recommendation))</p></div>
  $readingHtml
  <div class='finding-actions'>$drillHtml</div>
</article>
"@)
    }
    return $sb.ToString()
}

function Export-SecurityHtmlReport {
    param(
        [Parameter(Mandatory)][string]$Path
    )

    $navHtml = [System.Text.StringBuilder]::new()
    $panelHtml = [System.Text.StringBuilder]::new()

    $allCards = ConvertTo-FindingCardsHtml -Findings $allFindings
    $errBody = if ($CollectionErrors.Count -gt 0) {
        ConvertTo-HtmlTable -Data @($CollectionErrors) -TableId 'collection-errors-table'
    }
    else {
        "<p class='good-text'>No collection errors.</p>"
    }

    [void]$navHtml.Append("<div class='nav-group'>Overview</div>")
    [void]$navHtml.Append("<a class='nav-item active' href='#executive-summary' data-target='executive-summary'>Summary &amp; Findings</a>")
    [void]$navHtml.Append("<a class='nav-item' href='#collection-errors' data-target='collection-errors'>Collection Errors<span class='badge'>$($CollectionErrors.Count)</span></a>")

    [void]$panelHtml.Append(@"
<section class='panel active' id='executive-summary'>
  <div class='header' id='summary-header'>
    <div class='header-top'>
      <div>
        <h1>SQL Server Security Assessment</h1>
        <div class='meta'>Server: $(ConvertTo-HtmlEncoded $ServerIP) | Generated: $($ReportTimestamp.ToString('yyyy-MM-dd HH:mm:ss')) | v$ScriptVersion</div>
        <div class='meta'>Auth: $(ConvertTo-HtmlEncoded $authModeLabel) | Database scope: $(ConvertTo-HtmlEncoded $DatabaseScopeLabel)</div>
      </div>
      <div class='export-actions no-print'>
        <button type='button' id='btnPrintView' class='export-btn'>Export current view to PDF</button>
        <button type='button' id='btnPrintAll' class='export-btn secondary'>Export full report to PDF</button>
      </div>
    </div>
    <div class='score-row'>
      <div class='score'>
        <div class='score-value'>$score</div>
        <div class='score-label'>Security Score</div>
        <div class='score-status'>$healthLabel</div>
      </div>
      <div class='kpis'>
        <button type='button' class='kpi active-filter' data-filter='All'><div class='num'>$($allFindings.Count)</div><div class='lbl'>All Findings</div></button>
        <button type='button' class='kpi bad' data-filter='Critical'><div class='num'>$($CriticalIssues.Count)</div><div class='lbl'>Critical</div></button>
        <button type='button' class='kpi warn' data-filter='Warning'><div class='num'>$($WarningIssues.Count)</div><div class='lbl'>Warnings</div></button>
        <button type='button' class='kpi info' data-filter='Info'><div class='num'>$($InformationItems.Count)</div><div class='lbl'>Info</div></button>
        <button type='button' class='kpi' data-filter='Errors'><div class='num'>$($CollectionErrors.Count)</div><div class='lbl'>Collection Errors</div></button>
      </div>
    </div>
    <div class='severity-legend'>
      <div><strong>Critical</strong> — immediate exploit / privilege-escalation / trust-boundary breakage risk.</div>
      <div><strong>Warning</strong> — significant hardening gap that should be remediated soon.</div>
      <div><strong>Info</strong> — inventory or confirm-expected posture; useful context, lower urgency.</div>
    </div>
    <div class='note'>Click a KPI to filter findings on this page. Use <em>Open evidence</em> on a finding to drill into the detailed collector section. Use Export to PDF (browser print dialog → Save as PDF).</div>
  </div>

  <div id='findings-view' class='section'>
    <div class='findings-toolbar'>
      <h2 id='findings-heading'>All Findings <span class='count-pill' id='findings-count'>$($allFindings.Count)</span></h2>
      <p class='filter-hint' id='filter-hint'>Showing all severities. Click Critical / Warnings / Info to narrow.</p>
    </div>
    <div id='findings-cards'>$allCards</div>
  </div>

  <div id='errors-view' class='section' hidden>
    <h2>Collection Errors <span class='count-pill'>$($CollectionErrors.Count)</span></h2>
    <p class='note'>Permission or version gaps surface here; other sections still report.</p>
    $errBody
  </div>
</section>
"@)

    $sectionMeta = @(
        @{ Name = 'Instance Info'; Group = 'Identity' },
        @{ Name = 'SQL Services'; Group = 'Identity' },
        @{ Name = 'Surface Area'; Group = 'Hardening' },
        @{ Name = 'Logins'; Group = 'Access' },
        @{ Name = 'Server Role Membership'; Group = 'Access' },
        @{ Name = 'Server Permissions'; Group = 'Access' },
        @{ Name = 'Database Principals'; Group = 'Access' },
        @{ Name = 'Database Role Members'; Group = 'Access' },
        @{ Name = 'Orphaned Users'; Group = 'Access' },
        @{ Name = 'Encryption and TDE'; Group = 'Encryption' },
        @{ Name = 'Certificates'; Group = 'Encryption' },
        @{ Name = 'Always Encrypted'; Group = 'Encryption' },
        @{ Name = 'Endpoints'; Group = 'Network' },
        @{ Name = 'Linked Servers'; Group = 'Network' },
        @{ Name = 'Audit Configuration'; Group = 'Auditing' },
        @{ Name = 'Agent Jobs'; Group = 'Agent' },
        @{ Name = 'Credentials'; Group = 'Agent' }
    )

    $lastGroup = ''
    foreach ($meta in $sectionMeta) {
        $name = $meta.Name
        $rows = @($Sections[$name])
        $id = Get-SectionId $name
        if ($meta.Group -ne $lastGroup) {
            [void]$navHtml.Append("<div class='nav-group'>$($meta.Group)</div>")
            $lastGroup = $meta.Group
        }
        [void]$navHtml.Append("<a class='nav-item' href='#$id' data-target='$id'>$(ConvertTo-HtmlEncoded $name)<span class='badge'>$($rows.Count)</span></a>")
        $body = ConvertTo-HtmlTable -Data $rows -TableId $id
        [void]$panelHtml.Append(@"
<section class='panel' id='$id'>
  <div class='section'>
    <div class='section-toolbar no-print'>
      <button type='button' class='back-btn' data-target='executive-summary'>← Back to summary</button>
      <button type='button' class='export-btn secondary' onclick='window.print()'>Export this section to PDF</button>
    </div>
    <h2>$(ConvertTo-HtmlEncoded $name)</h2>
    <p class='note'>Evidence detail for findings that drill into this section.</p>
    $body
  </div>
</section>
"@)
    }

    [void]$navHtml.Append("<div class='nav-group'>Ops</div>")
    [void]$navHtml.Append("<a class='nav-item' href='#collection-errors' data-target='collection-errors'>Collection Errors<span class='badge'>$($CollectionErrors.Count)</span></a>")
    [void]$panelHtml.Append(@"
<section class='panel' id='collection-errors'>
  <div class='section'>
    <div class='section-toolbar no-print'>
      <button type='button' class='back-btn' data-target='executive-summary'>← Back to summary</button>
    </div>
    <h2>Collection Errors</h2>
    <p class='note'>Permission or version gaps surface here; other sections still report.</p>
    $errBody
  </div>
</section>
"@)

    $html = @"
<!DOCTYPE html>
<html lang='en'>
<head>
<meta charset='utf-8'/>
<meta name='viewport' content='width=device-width, initial-scale=1'/>
<title>SQL Security Assessment - $(ConvertTo-HtmlEncoded $ServerIP)</title>
<style>
:root{--navy:#0f2744;--blue:#1d4f91;--card:#fff;--bg:#eef2f7;--line:#d8e0ea;--muted:#64748b;--bad:#b91c1c;--warn:#b45309;--good:#15803d;--info:#1d4ed8}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Tahoma,sans-serif;background:var(--bg);color:#0f172a}
.sidebar{position:fixed;top:0;left:0;bottom:0;width:280px;background:var(--navy);color:#e2e8f0;overflow:auto;padding:16px 12px;z-index:20}
.sidebar-title{font-weight:700;font-size:15px;margin:0 8px 14px}.sidebar-title small{display:block;font-weight:400;color:#94a3b8;margin-top:4px}
.nav-group{margin:14px 8px 4px;padding-top:8px;border-top:1px solid #334155;color:#94a3b8;font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.nav-group:first-child{margin-top:0;padding-top:0;border-top:none}
.nav-item{display:flex;justify-content:space-between;gap:8px;align-items:center;color:#cbd5e1;text-decoration:none;padding:8px 10px;border-radius:8px;margin:2px 0;font-size:13px}
.nav-item:hover,.nav-item.active{background:#1a3658;color:#fff}
.badge,.count-pill{background:#334155;border-radius:999px;padding:1px 8px;font-size:11px;color:#fff}
.count-pill{background:var(--blue);margin-left:8px}
.main{margin-left:280px;padding:18px}
.panel{display:none}.panel.active{display:block}
.header,.section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px;margin-bottom:16px}
.header-top{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:flex-start}
.header h1{margin:0 0 6px;font-size:24px;color:var(--navy)}.meta{color:var(--muted);font-size:13px;margin-top:4px}
.score-row{display:flex;gap:18px;flex-wrap:wrap;margin:16px 0;align-items:stretch}
.score{background:linear-gradient(135deg,#0f2744,#1d4f91);color:#fff;border-radius:14px;padding:18px 24px;min-width:140px;text-align:center}
.score-value{font-size:42px;font-weight:700;line-height:1}.score-label{opacity:.9;margin-top:4px;font-size:13px}
.score-status{margin-top:6px;font-size:12px;font-weight:600}
.kpis{display:flex;gap:10px;flex-wrap:wrap}
.kpi{background:#fff;border:1px solid var(--line);border-radius:12px;padding:14px 18px;min-width:110px;cursor:pointer;font:inherit;text-align:left}
.kpi:hover{outline:2px solid #93c5fd;outline-offset:2px}
.kpi.active-filter{border-color:var(--blue);box-shadow:0 0 0 2px #93c5fd}
.kpi .num{font-size:28px;font-weight:700}.kpi .lbl{color:var(--muted);font-size:12px}
.kpi.bad .num{color:var(--bad)}.kpi.warn .num{color:var(--warn)}.kpi.info .num{color:var(--info)}
.severity-legend{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:0 0 14px}
.severity-legend div{background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-size:12px;line-height:1.4}
.section h2{margin:0 0 12px;font-size:18px;color:var(--navy)}
.note{background:#eff6ff;border-left:4px solid var(--blue);padding:12px;margin:0 0 14px}
.findings-toolbar{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:baseline;margin-bottom:8px}
.filter-hint{color:var(--muted);font-size:13px;margin:0}
.finding-card{border:1px solid var(--line);border-left-width:5px;border-radius:10px;padding:14px 16px;margin:0 0 12px;background:#fff}
.finding-card.sev-critical{border-left-color:var(--bad)}.finding-card.sev-warning{border-left-color:var(--warn)}.finding-card.sev-info{border-left-color:var(--info)}
.finding-card[hidden]{display:none!important}
.finding-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}
.finding-head h3{margin:0;font-size:16px;flex:1 1 220px;color:var(--navy)}
.sev-pill{display:inline-block;border-radius:999px;padding:2px 10px;font-size:11px;font-weight:700;color:#fff}
.sev-critical .sev-pill{background:var(--bad)}.sev-warning .sev-pill{background:var(--warn)}.sev-info .sev-pill{background:var(--info)}
.finding-cat{font-size:12px;color:var(--muted);background:#f1f5f9;border-radius:999px;padding:2px 8px}
.finding-detail{margin:0 0 10px;font-size:14px}
.finding-block{margin:0 0 10px}.finding-block p{margin:4px 0 0;font-size:13px;line-height:1.45}
.finding-label{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:#64748b}
.affected-list{margin:6px 0 0;padding-left:18px;font-size:13px}
.affected-list li{margin:2px 0}
.reading-link{font-size:13px;word-break:break-all;color:var(--blue)}
.finding-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
.drill-btn,.back-btn,.export-btn{border:1px solid #b8c4d6;border-radius:8px;background:#fff;padding:8px 12px;cursor:pointer;font-size:13px}
.drill-btn,.export-btn{background:linear-gradient(130deg,var(--blue),#1e40af);color:#fff;border:0;font-weight:600}
.export-btn.secondary{background:#fff;color:var(--navy);border:1px solid #b8c4d6}
.export-actions{display:flex;gap:8px;flex-wrap:wrap}
.section-toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.table-wrap{width:100%;overflow:auto;max-height:72vh}
.data-table{border-collapse:collapse;width:max-content;min-width:100%;font-size:12px}
.data-table th{position:sticky;top:0;background:var(--navy);color:#fff;text-align:left;padding:9px;white-space:nowrap}
.data-table td{padding:8px;border-bottom:1px solid var(--line);white-space:nowrap;vertical-align:top}
.data-table td.long-text{white-space:normal;max-width:80ch;word-break:break-word}
.data-table tr:nth-child(even){background:#f8fafc}
.no-data{color:var(--muted);font-style:italic}.good-text{color:var(--good)}
.footer{text-align:center;color:var(--muted);padding:24px}
@media(max-width:1100px){.severity-legend{grid-template-columns:1fr}}
@media(max-width:900px){.sidebar{position:static;width:auto}.main{margin-left:0}}
@media print{
  .sidebar,.no-print,.export-actions{display:none!important}
  .main{margin-left:0!important;padding:0}
  body{background:#fff}
  .panel{display:none!important}
  .panel.active{display:block!important}
  body.print-all .panel{display:block!important}
  body.print-all .finding-card[hidden]{display:block!important}
  .table-wrap{max-height:none;overflow:visible}
  .finding-card{break-inside:avoid}
  a.reading-link::after{content:' (' attr(href) ')';font-size:11px;color:#64748b}
}
</style>
</head>
<body>
<nav class='sidebar'>
  <div class='sidebar-title'>SQL Security Assessment<small>$(ConvertTo-HtmlEncoded $ServerIP) | $($ReportTimestamp.ToString('yyyy-MM-dd HH:mm'))</small></div>
  $($navHtml.ToString())
</nav>
<main class='main'>
$($panelHtml.ToString())
<footer class='footer'>SQL Server Security Assessment | generated $($ReportTimestamp.ToString('yyyy-MM-dd HH:mm')) | v$ScriptVersion</footer>
</main>
<script>
(function () {
  var links = document.querySelectorAll('.nav-item');
  var panels = document.querySelectorAll('.panel');
  var cards = Array.prototype.slice.call(document.querySelectorAll('#findings-cards .finding-card'));
  var findingsView = document.getElementById('findings-view');
  var errorsView = document.getElementById('errors-view');
  var heading = document.getElementById('findings-heading');
  var countPill = document.getElementById('findings-count');
  var hint = document.getElementById('filter-hint');
  var currentFilter = 'All';

  function show(id) {
    panels.forEach(function (p) { p.classList.toggle('active', p.id === id); });
    links.forEach(function (l) { l.classList.toggle('active', l.getAttribute('data-target') === id); });
    window.scrollTo(0, 0);
  }

  function setFilter(filter) {
    currentFilter = filter || 'All';
    document.querySelectorAll('.kpi[data-filter]').forEach(function (btn) {
      btn.classList.toggle('active-filter', btn.getAttribute('data-filter') === currentFilter);
    });

    if (currentFilter === 'Errors') {
      findingsView.hidden = true;
      errorsView.hidden = false;
      hint.textContent = 'Showing collection errors only.';
      show('executive-summary');
      return;
    }

    findingsView.hidden = false;
    errorsView.hidden = true;
    var visible = 0;
    cards.forEach(function (card) {
      var match = currentFilter === 'All' || card.getAttribute('data-severity') === currentFilter;
      card.hidden = !match;
      if (match) visible++;
    });
    var label = currentFilter === 'All' ? 'All Findings' : (currentFilter === 'Warning' ? 'Warning Findings' : (currentFilter + ' Findings'));
    heading.innerHTML = label + " <span class='count-pill' id='findings-count'>" + visible + '</span>';
    countPill = document.getElementById('findings-count');
    if (currentFilter === 'All') {
      hint.textContent = 'Showing all severities. Click Critical / Warnings / Info to narrow.';
    } else {
      hint.textContent = 'Filtered to ' + currentFilter + ' only. Click All Findings to reset.';
    }
    show('executive-summary');
  }

  links.forEach(function (link) {
    link.addEventListener('click', function (e) {
      e.preventDefault();
      show(link.getAttribute('data-target'));
    });
  });

  document.querySelectorAll('.kpi[data-filter]').forEach(function (btn) {
    btn.addEventListener('click', function () { setFilter(btn.getAttribute('data-filter')); });
  });

  document.querySelectorAll('.drill-btn, .back-btn').forEach(function (btn) {
    btn.addEventListener('click', function () { show(btn.getAttribute('data-target')); });
  });

  var btnPrintView = document.getElementById('btnPrintView');
  var btnPrintAll = document.getElementById('btnPrintAll');
  if (btnPrintView) {
    btnPrintView.addEventListener('click', function () {
      document.body.classList.remove('print-all');
      window.print();
    });
  }
  if (btnPrintAll) {
    btnPrintAll.addEventListener('click', function () {
      document.body.classList.add('print-all');
      var cleanup = function () {
        document.body.classList.remove('print-all');
        window.removeEventListener('afterprint', cleanup);
      };
      window.addEventListener('afterprint', cleanup);
      window.print();
    });
  }
})();
</script>
</body>
</html>
"@

    Set-Content -LiteralPath $Path -Value $html -Encoding UTF8
}

#endregion

#region ============================================================================
# EXCEL REPORT
# =================================================================================

function Get-SecurityExcelCategoryMap {
    @(
        [PSCustomObject]@{ Category = 'Identity'; Section = 'Instance Info'; Sheet = 'ID-Instance' }
        [PSCustomObject]@{ Category = 'Identity'; Section = 'SQL Services'; Sheet = 'ID-Services' }
        [PSCustomObject]@{ Category = 'Hardening'; Section = 'Surface Area'; Sheet = 'HD-Surface Area' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Logins'; Sheet = 'AC-Logins' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Server Role Membership'; Sheet = 'AC-Server Roles' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Server Permissions'; Sheet = 'AC-Server Perms' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Database Principals'; Sheet = 'AC-DB Principals' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Database Role Members'; Sheet = 'AC-DB Roles' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Orphaned Users'; Sheet = 'AC-Orphans' }
        [PSCustomObject]@{ Category = 'Encryption'; Section = 'Encryption and TDE'; Sheet = 'EN-TDE' }
        [PSCustomObject]@{ Category = 'Encryption'; Section = 'Certificates'; Sheet = 'EN-Certificates' }
        [PSCustomObject]@{ Category = 'Encryption'; Section = 'Always Encrypted'; Sheet = 'EN-Always Encrypted' }
        [PSCustomObject]@{ Category = 'Network'; Section = 'Endpoints'; Sheet = 'NW-Endpoints' }
        [PSCustomObject]@{ Category = 'Network'; Section = 'Linked Servers'; Sheet = 'NW-Linked Servers' }
        [PSCustomObject]@{ Category = 'Auditing'; Section = 'Audit Configuration'; Sheet = 'AU-Audit' }
        [PSCustomObject]@{ Category = 'Agent'; Section = 'Agent Jobs'; Sheet = 'AG-Jobs' }
        [PSCustomObject]@{ Category = 'Agent'; Section = 'Credentials'; Sheet = 'AG-Credentials' }
    )
}

function Test-AssessmentIsWindows {
    if (Get-Variable -Name IsWindows -Scope Global -ErrorAction SilentlyContinue) {
        return [bool]$IsWindows
    }
    return ($env:OS -eq 'Windows_NT')
}

function Test-AssessmentIsMacOS {
    if (Get-Variable -Name IsMacOS -Scope Global -ErrorAction SilentlyContinue) {
        return [bool]$IsMacOS
    }
    try {
        return [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
            [System.Runtime.InteropServices.OSPlatform]::OSX)
    }
    catch {
        return $false
    }
}

function Open-AssessmentReportFile {
    <#
      Invoke-Item is unreliable on PowerShell 7 for macOS/Linux (often throws
      "Unable to find the specified file" even when the path exists). Use the
      platform openers instead and never fail the assessment if open fails.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host ("Report file not found to open: {0}" -f $Path) -ForegroundColor Yellow
        return
    }

    try {
        if (Test-AssessmentIsWindows) {
            Invoke-Item -LiteralPath $Path
            return
        }
        if (Test-AssessmentIsMacOS) {
            & /usr/bin/open -- $Path
            if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
                throw "open exited with code $LASTEXITCODE"
            }
            return
        }
        if (Get-Command xdg-open -ErrorAction SilentlyContinue) {
            & xdg-open -- $Path
            return
        }
        Start-Process -FilePath $Path -ErrorAction Stop
    }
    catch {
        Write-Host ("Could not open report automatically: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        Write-Host ("Open manually: {0}" -f $Path) -ForegroundColor Yellow
    }
}

function Get-AssessmentExcelColor {
    # Prefer System.Drawing when available; fall back to hex strings for ImportExcel on macOS/Linux.
    param([Parameter(Mandatory)][string]$Hex)

    try {
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        return [System.Drawing.ColorTranslator]::FromHtml($Hex)
    }
    catch {
        return $Hex
    }
}

function Set-AssessmentExcelColumnWidths {
    <#
      AutoFitColumns in EPPlus/ImportExcel uses Windows GDI (Windows.Win32.PInvoke) and
      throws TypeInitializationException on macOS/Linux. Prefer AutoFit on Windows only;
      otherwise size columns from sampled cell text lengths.
    #>
    param(
        [Parameter(Mandatory)]$Worksheet,
        [double]$MinWidth = 10,
        [double]$MaxWidth = 55,
        [int]$MaxRowsToSample = 250
    )

    if ($null -eq $Worksheet -or $null -eq $Worksheet.Dimension) { return }

    if (Test-AssessmentIsWindows) {
        try {
            $Worksheet.Cells[$Worksheet.Dimension.Address].AutoFitColumns($MinWidth, $MaxWidth)
            return
        }
        catch {
            Write-Verbose ("AutoFitColumns unavailable; using heuristic widths. {0}" -f $_.Exception.Message)
        }
    }

    $startCol = $Worksheet.Dimension.Start.Column
    $endCol = $Worksheet.Dimension.End.Column
    $startRow = $Worksheet.Dimension.Start.Row
    $endRow = $Worksheet.Dimension.End.Row
    $sampleEnd = [Math]::Min($endRow, $startRow + [Math]::Max(0, $MaxRowsToSample - 1))

    for ($col = $startCol; $col -le $endCol; $col++) {
        $maxLen = 8
        for ($row = $startRow; $row -le $sampleEnd; $row++) {
            $text = $Worksheet.Cells[$row, $col].Text
            if (-not [string]::IsNullOrEmpty($text) -and $text.Length -gt $maxLen) {
                $maxLen = $text.Length
            }
        }
        $width = [Math]::Min($MaxWidth, [Math]::Max($MinWidth, ($maxLen * 1.05) + 2))
        $Worksheet.Column($col).Width = $width
    }
}

function Export-SecurityExcelReport {
    param([Parameter(Mandatory)][string]$ExcelPath)

    if (-not (Get-Module -ListAvailable -Name ImportExcel)) {
        throw "ImportExcel module is required for Excel output. Install with: Install-Module ImportExcel -Scope CurrentUser"
    }
    Import-Module ImportExcel -ErrorAction Stop

    $skyBlue = Get-AssessmentExcelColor '#87CEFA'
    $paleBlue = Get-AssessmentExcelColor '#E6F4FD'
    $darkBlue = Get-AssessmentExcelColor '#0F2744'
    $criticalColor = Get-AssessmentExcelColor '#B91C1C'
    $warningColor = Get-AssessmentExcelColor '#B45309'
    $goodColor = Get-AssessmentExcelColor '#15803D'
    $thinBorder = [OfficeOpenXml.Style.ExcelBorderStyle]::Thin
    $subtitle = "Server: $ServerIP | Generated: $($ReportTimestamp.ToString('yyyy-MM-dd HH:mm:ss'))"

    if (Test-Path -LiteralPath $ExcelPath) { Remove-Item -LiteralPath $ExcelPath -Force }

    $usedSheetNames = @{}
    [void](Get-SafeWorksheetName -Name 'Summary' -UsedNames $usedSheetNames)
    [void](Get-SafeWorksheetName -Name 'Contents' -UsedNames $usedSheetNames)

    $excel = Open-ExcelPackage -Path $ExcelPath -Create
    try {
        $summarySheet = Add-Worksheet -ExcelPackage $excel -WorksheetName 'Summary'
        $summarySheet.Cells['A1'].Value = 'SQL Server Security Assessment'
        Set-ExcelRange -Worksheet $summarySheet -Range 'A1:E1' -Merge -Bold -FontSize 18 `
            -FontColor $darkBlue -BackgroundColor $skyBlue -HorizontalAlignment Left
        $summarySheet.Row(1).Height = 30

        $kpiRows = @(
            @('Server', [string]$ServerIP),
            @('Generated', $ReportTimestamp.ToString('yyyy-MM-dd HH:mm:ss')),
            @('Auth mode', $authModeLabel),
            @('Database scope', $DatabaseScopeLabel),
            @('Security Score', "$score / 100"),
            @('Status', $healthLabel),
            @('Critical Findings', @($CriticalIssues).Count),
            @('Warnings', @($WarningIssues).Count),
            @('Info Notes', @($InformationItems).Count),
            @('Collection Errors', @($CollectionErrors).Count),
            @('Script version', $ScriptVersion)
        )
        $rowIndex = 3
        foreach ($kpi in $kpiRows) {
            $summarySheet.Cells[$rowIndex, 1].Value = $kpi[0]
            $summarySheet.Cells[$rowIndex, 2].Value = $kpi[1]
            $rowIndex++
        }
        $kpiEndRow = $rowIndex - 1
        Set-ExcelRange -Worksheet $summarySheet -Range "A3:A$kpiEndRow" -Bold -FontColor $darkBlue -BackgroundColor $paleBlue
        $kpiRange = $summarySheet.Cells["A3:B$kpiEndRow"]
        foreach ($side in 'Top', 'Bottom', 'Left', 'Right') { $kpiRange.Style.Border.$side.Style = $thinBorder }
        $healthColor = switch ($healthClass) { 'good' { $goodColor } 'warn' { $warningColor } default { $criticalColor } }
        Set-ExcelRange -Worksheet $summarySheet -Range 'B7:B8' -Bold -FontColor $healthColor
        if (@($CriticalIssues).Count -gt 0) { Set-ExcelRange -Worksheet $summarySheet -Range 'B9' -Bold -FontColor $criticalColor }
        if (@($WarningIssues).Count -gt 0) { Set-ExcelRange -Worksheet $summarySheet -Range 'B10' -Bold -FontColor $warningColor }
        $summarySheet.Column(1).Width = 22
        $summarySheet.Column(2).Width = 55

        $findingsTitleRow = $kpiEndRow + 2
        $summarySheet.Cells[$findingsTitleRow, 1].Value = 'All Findings (Critical, Warning, Info)'
        Set-ExcelRange -Worksheet $summarySheet -Range "A${findingsTitleRow}:E${findingsTitleRow}" -Merge -Bold `
            -FontSize 13 -FontColor $darkBlue -BackgroundColor $skyBlue
        $findingRows = @(ConvertTo-ExportObject -Data $allFindings |
                Select-Object Severity, Category, Item, Detail, Why, AffectedObjects, Recommendation, FurtherReading, EvidenceSection)
        if ($findingRows.Count -gt 0) {
            $excel = $findingRows | Export-Excel -ExcelPackage $excel -WorksheetName 'Summary' `
                -StartRow ($findingsTitleRow + 1) -TableName 'Findings' -TableStyle 'Medium2' -PassThru
            $summarySheet.Column(3).Width = 34
            $summarySheet.Column(4).Width = 70
            $summarySheet.Column(4).Style.WrapText = $true
            $summarySheet.Column(5).Width = 55
            $summarySheet.Column(5).Style.WrapText = $true
        }
        else {
            $summarySheet.Cells[($findingsTitleRow + 1), 1].Value = 'No findings were recorded.'
        }

        $contentsSheet = Add-Worksheet -ExcelPackage $excel -WorksheetName 'Contents'
        $contentsSheet.Cells[1, 1].Value = 'Workbook Contents'
        Set-ExcelRange -Worksheet $contentsSheet -Range 'A1:D1' -Merge -Bold -FontSize 13 `
            -FontColor $darkBlue -BackgroundColor $skyBlue
        $contentsSheet.Cells[2, 1].Value = $subtitle
        $contentsRows = [System.Collections.Generic.List[object]]::new()
        foreach ($entry in @(Get-SecurityExcelCategoryMap)) {
            $sectionRows = @(ConvertTo-ExportObject -Data $Sections[$entry.Section])
            if ($sectionRows.Count -eq 0) { continue }
            $contentsRows.Add([PSCustomObject]@{
                    Category  = $entry.Category
                    Worksheet = $entry.Sheet
                    Section   = $entry.Section
                    RowCount  = $sectionRows.Count
                })
        }
        if (@($CollectionErrors).Count -gt 0) {
            $contentsRows.Add([PSCustomObject]@{
                    Category  = 'Ops'
                    Worksheet = 'Ops-Errors'
                    Section   = 'Collection Errors'
                    RowCount  = @($CollectionErrors).Count
                })
        }
        if ($contentsRows.Count -gt 0) {
            $excel = @($contentsRows) | Export-Excel -ExcelPackage $excel -WorksheetName 'Contents' `
                -StartRow 3 -TableName 'tbl_Contents' -TableStyle 'Medium2' -PassThru
            $contentsSheet.View.FreezePanes(4, 1)
            $contentsSheet.Column(1).Width = 16
            $contentsSheet.Column(2).Width = 24
            $contentsSheet.Column(3).Width = 28
            $contentsSheet.Column(4).Width = 12
        }

        foreach ($entry in @(Get-SecurityExcelCategoryMap)) {
            $rows = @(ConvertTo-ExportObject -Data $Sections[$entry.Section])
            if ($rows.Count -eq 0) { continue }
            $sheetName = Get-SafeWorksheetName -Name $entry.Sheet -UsedNames $usedSheetNames
            $tableName = 'tbl_' + (($entry.Category + '_' + $entry.Section) -replace '\W', '_')
            if ($tableName.Length -gt 250) { $tableName = $tableName.Substring(0, 250) }
            $excel = $rows | Export-Excel -ExcelPackage $excel -WorksheetName $sheetName `
                -StartRow 3 -TableName $tableName -TableStyle 'Medium2' -PassThru
            $sectionSheet = $excel.Workbook.Worksheets[$sheetName]
            $sectionSheet.Cells[1, 1].Value = ('{0} - {1}' -f $entry.Category, $entry.Section)
            $lastColumn = $sectionSheet.Dimension.End.Column
            Set-ExcelRange -Worksheet $sectionSheet -Range ($sectionSheet.Cells[1, 1, 1, [Math]::Max($lastColumn, 4)].Address) `
                -Merge -Bold -FontSize 13 -FontColor $darkBlue -BackgroundColor $skyBlue
            $sectionSheet.Cells[2, 1].Value = $subtitle
            Set-ExcelRange -Worksheet $sectionSheet -Range ($sectionSheet.Cells[2, 1, 2, [Math]::Max($lastColumn, 4)].Address) `
                -Merge -FontColor $darkBlue
            $sectionSheet.View.FreezePanes(4, 1)
            Set-AssessmentExcelColumnWidths -Worksheet $sectionSheet -MinWidth 10 -MaxWidth 55
        }

        if (@($CollectionErrors).Count -gt 0) {
            $errSheetName = Get-SafeWorksheetName -Name 'Ops-Errors' -UsedNames $usedSheetNames
            $errRows = @(ConvertTo-ExportObject -Data @($CollectionErrors))
            $excel = $errRows | Export-Excel -ExcelPackage $excel -WorksheetName $errSheetName `
                -StartRow 3 -TableName 'tbl_CollectionErrors' -TableStyle 'Medium2' -PassThru
            $errSheet = $excel.Workbook.Worksheets[$errSheetName]
            $errSheet.Cells[1, 1].Value = 'Collection Errors'
            Set-ExcelRange -Worksheet $errSheet -Range 'A1:D1' -Merge -Bold -FontSize 13 `
                -FontColor $darkBlue -BackgroundColor $skyBlue
            $errSheet.Cells[2, 1].Value = $subtitle
            $errSheet.View.FreezePanes(4, 1)
            Set-AssessmentExcelColumnWidths -Worksheet $errSheet -MinWidth 10 -MaxWidth 80
        }

        Close-ExcelPackage $excel
    }
    catch {
        try { Close-ExcelPackage $excel -Abort } catch { }
        throw
    }
}

#endregion

#region ============================================================================
# OUTPUT
# =================================================================================

$htmlPath = $null
$excelPathOut = $null

try {
    if ($WantHtml) {
        Write-Host "Writing HTML report..." -ForegroundColor Cyan
        Export-SecurityHtmlReport -Path $ReportFilePath
        $htmlPath = $ReportFilePath
        Write-AssessmentLog -Severity INFO -Section 'Report' -Message "HTML written: $ReportFilePath"
        Write-Host "HTML: $ReportFilePath" -ForegroundColor Green
    }

    if ($WantExcel) {
        Write-Host "Writing Excel report..." -ForegroundColor Cyan
        try {
            Export-SecurityExcelReport -ExcelPath $ExcelFilePath
            $excelPathOut = $ExcelFilePath
            Write-AssessmentLog -Severity INFO -Section 'Report' -Message "Excel written: $ExcelFilePath"
            Write-Host "Excel: $ExcelFilePath" -ForegroundColor Green
        }
        catch {
            Write-AssessmentLog -Severity ERROR -Section 'Report' -Message 'Excel export failed.' -ErrorRecord $_
            Write-Host ("Excel export FAILED: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
            Write-Host 'HTML/log outputs (if requested) were still written.' -ForegroundColor Yellow
        }
    }
}
finally {
    Close-AssessmentSqlConnection -Connection $SqlServer
    $SqlServer = $null
}

Write-AssessmentLog -Severity INFO -Section 'Complete' -Message 'Assessment finished.'
Write-Host 'Assessment complete.' -ForegroundColor Green

if ($OpenReport) {
    $toOpen = $null
    if ($htmlPath -and (Test-Path -LiteralPath $htmlPath)) {
        $toOpen = $htmlPath
    }
    elseif ($excelPathOut -and (Test-Path -LiteralPath $excelPathOut)) {
        $toOpen = $excelPathOut
    }
    elseif ($htmlPath) {
        $toOpen = $htmlPath
    }
    elseif ($excelPathOut) {
        $toOpen = $excelPathOut
    }

    if ($toOpen) {
        Open-AssessmentReportFile -Path $toOpen
    }
}

[PSCustomObject]@{
    Server             = $ServerIP
    OutputFormat       = $ResolvedOutputFormat
    ReportPath         = $htmlPath
    ExcelReportPath    = $excelPathOut
    LogFilePath        = $LogFilePath
    SecurityScore      = $score
    HealthStatus       = $healthLabel
    CriticalIssues     = $CriticalIssues.Count
    WarningIssues      = $WarningIssues.Count
    InformationItems   = $InformationItems.Count
    CollectionErrors   = $CollectionErrors.Count
    DatabasesAssessed  = $TargetDatabases
    ScriptVersion      = $ScriptVersion
}

#endregion
