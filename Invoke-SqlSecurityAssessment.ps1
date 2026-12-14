<#
.SYNOPSIS
    SQL Server security hardening assessment collector (HTML and Excel).

.DESCRIPTION
    Connects remotely with a least-privilege account (SQL or Windows auth) via
    built-in ADO.NET, collects security configuration / access / encryption /
    certificate / TLS-adjacent / Agent / backup / AI-REST evidence, evaluates
    findings (CIS-aligned check IDs where practical), and writes HTML and/or
    Excel reports plus an audit log.

    Pattern and reporting style aligned with ps_report_collector
    (Invoke-SqlInitialAssessment). Coverage tracks initial_requirement.md and
    SQL_Server_2022_2025_Security_Key_Areas.md.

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
.PARAMETER d
    Treat certificate-expiry severity as Development (Warning max). Alias for non-prod labs.
.PARAMETER p
    Treat certificate-expiry severity as Production/UAT (Critical allowed for in-use expiry).
    Default (neither -d nor -p): Auto from edition (Standard/Enterprise => prod-grade; Developer/Express => dev).

.EXAMPLE
    $cred = Get-Credential -UserName SqlSecAssess
    .\Invoke-SqlSecurityAssessment.ps1 -ServerIP '192.168.1.100' -Credential $cred -OpenReport

.EXAMPLE
    .\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01\PROD' -WindowsAuthentication -o Both -p

.EXAMPLE
    $cred = Get-Credential
    .\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql01,1433' -Credential $cred `
        -Database 'AppDB,ClaimsDB' -Encrypt -TrustServerCertificate

.EXAMPLE
    .\Invoke-SqlSecurityAssessment.ps1 -ServerIP 'sql-dev' -WindowsAuthentication -d -OpenReport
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
    [int]$CertExpiryWarnDays = 30,

    [Parameter()]
    [Alias('Dev', 'Development')]
    [switch]$d,

    [Parameter()]
    [Alias('Prod', 'Production', 'UAT')]
    [switch]$p
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PSCmdlet.ParameterSetName -eq 'SqlAuth' -and -not $WindowsAuthentication -and $null -eq $Credential) {
    throw "Provide -Credential for SQL authentication, or use -WindowsAuthentication."
}
if ($d -and $p) {
    throw "Use either -d (Development) or -p (Production/UAT) for certificate severity, not both."
}
$CertEnvironmentMode = if ($p) { 'Production' } elseif ($d) { 'Development' } else { 'Auto' }
$ResolvedOutputFormat = $OutputFormat
if ($ExportExcel -and $OutputFormat -eq 'Html') {
    $ResolvedOutputFormat = 'Both'
}
$WantHtml = $ResolvedOutputFormat -in @('Html', 'Both')
$WantExcel = $ResolvedOutputFormat -in @('Excel', 'Both')

#region ============================================================================
# INITIALIZATION
# =================================================================================

$ScriptVersion = '0.4.2'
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
$CisResults = [System.Collections.Generic.List[object]]::new()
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
    LoginAuditErrorLog = '18_login_audit_errorlogs.sql'
    BackupEncryption   = '19_backup_encryption.sql'
    DataProtection     = '20_data_protection.sql'
    AiRestEgress       = '21_ai_rest_egress.sql'
    PublicPermissions  = '22_public_permissions.sql'
    TcpListeners       = '23_tcp_listeners.sql'
    ForceEncryption    = '24_force_encryption.sql'
    BackupOperators    = '25_backup_operators.sql'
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
        [string]$CheckId = '',
        [string]$CisRefs = '',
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
        CheckId          = $CheckId
        CisRefs          = $CisRefs
        AffectedObjects  = ($affected -join '; ')
        AffectedList     = $affected
    }
    switch ($Severity) {
        'Critical' { $CriticalIssues.Add($finding) }
        'Warning'  { $WarningIssues.Add($finding) }
        'Info'     { $InformationItems.Add($finding) }
    }
}

function Add-CisResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CheckId,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][ValidateSet('Pass', 'Fail', 'Warn', 'NA')][string]$Status,
        [string]$CisRefs = '',
        [string]$Detail = '',
        [string]$EvidenceSection = ''
    )

    $CisResults.Add([PSCustomObject]@{
            CheckId         = $CheckId
            Title           = $Title
            Status          = $Status
            CisRefs         = $CisRefs
            Detail          = $Detail
            EvidenceSection = $EvidenceSection
        })
}

function Get-FirstObject {
    <#
      Unwrap a pipeline / @() selection to a single object.
      Under Set-StrictMode, Object[] does not expose row properties (ValueInUse, etc.),
      and @($null) is a 1-element array that is not -eq $null.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Items)
    foreach ($item in @($Items)) {
        if ($null -ne $item -and -not ($item -is [System.DBNull])) {
            return $item
        }
    }
    return $null
}

function Get-ObjectPropertyValue {
    param(
        [AllowNull()][object]$Object,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Get-SurfaceConfigValue {
    param([string]$Name)
    $row = Get-FirstObject -Items @(
        $Sections['Surface Area'] |
            Where-Object { [string](Get-ObjectPropertyValue -Object $_ -Name 'ConfigurationName') -eq $Name }
    )
    if ($null -eq $row) { return $null }
    return (Get-ObjectPropertyValue -Object $row -Name 'ValueInUse')
}

function Test-IsProductionGradeSqlEdition {
    param([AllowNull()][string]$Edition)
    if ([string]::IsNullOrWhiteSpace($Edition)) { return $false }
    # Standard / Enterprise (and close SKUs) = prod/UAT-style licensing for cert severity.
    return [bool]($Edition -match 'Enterprise|Standard|Business Intelligence|Datacenter|Evaluation')
}

function Test-IsDevelopmentSqlEdition {
    param([AllowNull()][string]$Edition)
    if ([string]::IsNullOrWhiteSpace($Edition)) { return $false }
    return [bool]($Edition -match 'Developer|Express|LocalDB|Web')
}

function Resolve-AssessmentEnvironmentContext {
    param(
        [AllowNull()][string]$Edition,
        [ValidateSet('Auto', 'Production', 'Development')][string]$Requested = 'Auto'
    )

    $edition = if ($null -eq $Edition) { '' } else { [string]$Edition }
    $isProdEdition = Test-IsProductionGradeSqlEdition -Edition $edition
    $isDevEdition = Test-IsDevelopmentSqlEdition -Edition $edition

    switch ($Requested) {
        'Production' {
            return [PSCustomObject]@{
                Label              = 'Production/UAT'
                EnforceProdCerts   = $true
                ClassificationNote = 'Forced by -p (Production/UAT certificate severity).'
                Edition            = $edition
                Mode               = 'Production'
            }
        }
        'Development' {
            return [PSCustomObject]@{
                Label              = 'Development'
                EnforceProdCerts   = $false
                ClassificationNote = 'Forced by -d (Development certificate severity; expiry capped at Warning).'
                Edition            = $edition
                Mode               = 'Development'
            }
        }
        default {
            if ($isProdEdition) {
                return [PSCustomObject]@{
                    Label              = 'Production/UAT-grade (edition)'
                    EnforceProdCerts   = $true
                    ClassificationNote = ("Auto: edition '{0}' is Standard/Enterprise-class — certificate expiry can be Critical. Use -d to force Dev scoring." -f $edition)
                    Edition            = $edition
                    Mode               = 'Auto'
                }
            }
            if ($isDevEdition) {
                return [PSCustomObject]@{
                    Label              = 'Development (edition)'
                    EnforceProdCerts   = $false
                    ClassificationNote = ("Auto: edition '{0}' treated as non-prod — certificate expiry capped at Warning. Use -p for Prod/UAT scoring." -f $edition)
                    Edition            = $edition
                    Mode               = 'Auto'
                }
            }
            return [PSCustomObject]@{
                Label              = 'Unknown (conservative)'
                EnforceProdCerts   = $true
                ClassificationNote = ("Auto: edition '{0}' not recognized as Developer/Express — using production-grade certificate severity. Use -d or -p to override." -f $edition)
                Edition            = $edition
                Mode               = 'Auto'
            }
        }
    }
}

function Get-CertificateExpirySeverity {
    param(
        [Parameter(Mandatory)][ValidateSet('Expired', 'Expiring')][string]$Kind,
        [Parameter(Mandatory)][bool]$InUse,
        [AllowNull()][object]$DaysUntilExpiry,
        [Parameter(Mandatory)][bool]$EnforceProdCerts
    )
    $days = $null
    if ($null -ne $DaysUntilExpiry -and -not ($DaysUntilExpiry -is [System.DBNull])) {
        $days = [int]$DaysUntilExpiry
    }

    if (-not $EnforceProdCerts) {
        # Dev / Express: never Critical for cert expiry hygiene.
        if ($Kind -eq 'Expired') { return 'Warning' }
        if ($null -ne $days -and $days -le 7 -and $InUse) { return 'Warning' }
        if ($null -ne $days -and $days -le 30) { return 'Info' }
        return 'Info'
    }

    # Prod / UAT / Standard|Enterprise: full severity.
    if ($Kind -eq 'Expired') {
        return $(if ($InUse) { 'Critical' } else { 'Warning' })
    }
    if ($null -eq $days) { return 'Info' }
    if ($InUse) {
        if ($days -le 7) { return 'Critical' }
        if ($days -le 30) { return 'Warning' }
        return 'Info'
    }
    if ($days -le 7) { return 'Warning' }
    return 'Info'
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
[void](Invoke-AssessmentQuery -Name 'Login Audit and Error Logs' -Query (Get-AssessmentSql -Name LoginAuditErrorLog))
[void](Invoke-AssessmentQuery -Name 'Backup Encryption' -Query (Get-AssessmentSql -Name BackupEncryption) -Database 'msdb')
[void](Invoke-PerDatabaseAssessmentQuery -Name 'Data Protection' -Query (Get-AssessmentSql -Name DataProtection) -DatabaseNames $TargetDatabases)
[void](Invoke-AssessmentQuery -Name 'AI REST Egress' -Query (Get-AssessmentSql -Name AiRestEgress))
[void](Invoke-PerDatabaseAssessmentQuery -Name 'Public Permissions' -Query (Get-AssessmentSql -Name PublicPermissions) -DatabaseNames $TargetDatabases)
[void](Invoke-AssessmentQuery -Name 'TCP Listeners' -Query (Get-AssessmentSql -Name TcpListeners))
[void](Invoke-AssessmentQuery -Name 'Force Encryption' -Query (Get-AssessmentSql -Name ForceEncryption))
[void](Invoke-AssessmentQuery -Name 'Backup Operators' -Query (Get-AssessmentSql -Name BackupOperators) -Database 'msdb')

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
    RemoteAccess   = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-the-remote-access-server-configuration-option'
    RestEndpoint   = 'https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/sp-invoke-external-rest-endpoint-transact-sql'
    BackupEncrypt  = 'https://learn.microsoft.com/en-us/sql/relational-databases/backup-restore/backup-encryption'
    AlwaysEnc      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/always-encrypted-database-engine'
    Rls            = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/row-level-security'
    ErrorLogs      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/scm-services-configure-sql-server-error-logs'
    LoginAudit     = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/sql-server-security-best-practices'
    ForceEncrypt   = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-sql-server-encryption'
    Listeners      = 'https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-views/sys-dm-tcp-listener-states-transact-sql'
}

if ($TrustServerCertificate) {
    Add-Finding -Severity Warning -Category 'TLS / Endpoints' -Item 'Assessment used TrustServerCertificate' `
        -CheckId 'TLS-CLIENT-01' -CisRefs 'CIS §7 (encryption in transit)' `
        -Detail 'This assessment connected with TrustServerCertificate=True (encryption without CA validation).' `
        -Why 'Warning because encryption without certificate validation can still allow MITM; production clients should use Encrypt=True and TrustServerCertificate=False with a CA-issued cert.' `
        -Recommendation 'Use a CA certificate with correct SAN; clients should set Encrypt=True; TrustServerCertificate=False. Reserve TrustServerCertificate for labs only.' `
        -FurtherReading $Doc.Endpoints -EvidenceSection 'Instance Info'
}

$instance = Get-FirstObject -Items @($Sections['Instance Info'])
$editionName = if ($null -ne $instance) { [string](Get-ObjectPropertyValue -Object $instance -Name 'Edition') } else { '' }
$EnvContext = Resolve-AssessmentEnvironmentContext -Edition $editionName -Requested $CertEnvironmentMode
$envSwitchLabel = if ($p) { '-p' } elseif ($d) { '-d' } else { '(none / Auto)' }
Add-Finding -Severity Info -Category 'Assessment Scope' -Item 'Environment classification for certificate severity' `
    -CheckId 'INST-02' -CisRefs 'CIS §7 / cert lifecycle' `
    -Detail ("Switch={0}; Mode={1}; Classified as {2}. {3}" -f $envSwitchLabel, $CertEnvironmentMode, $EnvContext.Label, $EnvContext.ClassificationNote) `
    -Why 'Info because certificate Critical vs Warning depends on whether this instance is treated as Production/UAT-grade or Development.' `
    -Recommendation 'Use -p for Production/UAT certificate severity, or -d for Development (Warning max). Omit both for Auto from edition.' `
    -EvidenceSection 'Instance Info' `
    -AffectedObjects @($EnvContext.Label, $editionName, $envSwitchLabel)

if ($null -ne $instance) {
    if (Test-FlagOn (Get-ObjectPropertyValue -Object $instance -Name 'WindowsAuthOnly')) {
        Add-Finding -Severity Info -Category 'Authentication' -Item 'Windows Authentication Only' `
            -CheckId 'AUTH-01' -CisRefs 'CIS §3' `
            -Detail 'SERVERPROPERTY IsIntegratedSecurityOnly = 1 (Windows auth only).' `
            -Why 'Info because this is the preferred authentication posture for domain environments; recorded for inventory.' `
            -Recommendation 'Keep Windows Authentication Only unless Mixed Mode is explicitly required. Prefer Entra/Windows over SQL auth.' `
            -FurtherReading $Doc.AuthMode -EvidenceSection 'Instance Info'
    }
    else {
        Add-Finding -Severity Warning -Category 'Authentication' -Item 'Mixed Mode Authentication' `
            -CheckId 'AUTH-01' -CisRefs 'CIS §3' `
            -Detail 'SQL Server is not Windows-authentication-only (Mixed Mode likely enabled).' `
            -Why 'Warning because Mixed Mode allows SQL logins, which expands credential-stuffing and weak-password attack surface compared with Windows-only auth.' `
            -Recommendation 'Prefer Windows/Entra auth; if Mixed Mode is required, enforce password policy on all SQL logins and audit sa usage.' `
            -FurtherReading $Doc.AuthMode -EvidenceSection 'Instance Info'
    }
    $productVersion = Get-ObjectPropertyValue -Object $instance -Name 'ProductVersion'
    if (Test-HasValue $productVersion) {
        Add-Finding -Severity Info -Category 'Patch Posture' -Item 'Product Version' `
            -CheckId 'INST-01' -CisRefs 'CIS §1' `
            -Detail ("Version={0}; Level={1}; Update={2}; Edition={3}" -f `
                $productVersion,
                (Get-ObjectPropertyValue -Object $instance -Name 'ProductLevel'),
                (Get-ObjectPropertyValue -Object $instance -Name 'ProductUpdateLevel'),
                $editionName) `
            -Why 'Info to document the exact build under review so patch currency can be verified against Microsoft guidance.' `
            -Recommendation 'Confirm CU/GDR is current against Microsoft build guidance; include drivers, backup agents, and admin tools.' `
            -FurtherReading $Doc.Builds -EvidenceSection 'Instance Info' `
            -AffectedObjects @("$productVersion / $editionName")
    }
}

foreach ($cfg in @($Sections['Surface Area'])) {
    $name = [string]$cfg.ConfigurationName
    $inUse = Get-ObjectPropertyValue -Object $cfg -Name 'ValueInUse'
    $configured = Get-ObjectPropertyValue -Object $cfg -Name 'ConfiguredValue'
    switch ($name) {
        'xp_cmdshell' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Critical -Category 'Surface Area' -Item 'xp_cmdshell enabled' `
                    -CheckId 'SA-01' -CisRefs 'CIS §2' `
                    -Detail 'xp_cmdshell is enabled (value_in_use=1).' `
                    -Why 'Critical because a compromised or over-privileged SQL session can run OS commands as the SQL service account (shell access, file writes, lateral movement). This is direct host impact, not a hygiene-only finding.' `
                    -Recommendation 'Disable xp_cmdshell unless there is a documented, tightly controlled requirement.' `
                    -FurtherReading $Doc.XpCmdshell -EvidenceSection 'Surface Area'
            }
        }
        'Ole Automation Procedures' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Critical -Category 'Surface Area' -Item 'OLE Automation enabled' `
                    -CheckId 'SA-02' -CisRefs 'CIS §2' `
                    -Detail 'Ole Automation Procedures is enabled.' `
                    -Why 'Critical because OLE Automation can create COM objects from T-SQL and interact with the OS/network under the SQL service identity—an established privilege-escalation and host-abuse path.' `
                    -Recommendation 'Disable OLE Automation Procedures.' `
                    -FurtherReading $Doc.OleAutomation -EvidenceSection 'Surface Area'
            }
        }
        'Ad Hoc Distributed Queries' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'Ad Hoc Distributed Queries enabled' `
                    -CheckId 'SA-03' -CisRefs 'CIS §2' `
                    -Detail 'Ad Hoc Distributed Queries is enabled (OPENROWSET/OPENDATASOURCE risk).' `
                    -Why 'Warning because OPENROWSET/OPENDATASOURCE can reach arbitrary remote data sources without a controlled linked-server definition.' `
                    -Recommendation 'Disable unless required; prefer linked servers with least privilege.' `
                    -FurtherReading $Doc.AdHoc -EvidenceSection 'Surface Area'
            }
        }
        'clr enabled' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'CLR enabled' `
                    -CheckId 'SA-04' -CisRefs 'CIS §2' `
                    -Detail 'clr enabled = 1.' `
                    -Why 'Warning because CLR widens the attack surface with .NET assemblies inside the engine; unused CLR should stay off.' `
                    -Recommendation 'Disable CLR if unused; ensure clr strict security is on when CLR is required; assemblies should be SAFE only if CLR is required.' `
                    -FurtherReading $Doc.Clr -EvidenceSection 'Surface Area'
            }
        }
        'clr strict security' {
            if (-not (Test-FlagOn $inUse)) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'CLR strict security off' `
                    -CheckId 'SA-05' -CisRefs 'CIS §2' `
                    -Detail 'clr strict security = 0.' `
                    -Why 'Warning because without CLR strict security, unsigned/unsafe assemblies are easier to load when CLR is in use.' `
                    -Recommendation 'Enable clr strict security whenever CLR remains enabled.' `
                    -FurtherReading $Doc.Clr -EvidenceSection 'Surface Area'
            }
        }
        'cross db ownership chaining' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'Cross DB ownership chaining' `
                    -CheckId 'SA-06' -CisRefs 'CIS §2' `
                    -Detail 'Server-level cross db ownership chaining is enabled.' `
                    -Why 'Warning because server-wide ownership chaining can unintentionally allow privilege paths across databases.' `
                    -Recommendation 'Disable server-level chaining; enable only per database when justified.' `
                    -FurtherReading $Doc.Chaining -EvidenceSection 'Surface Area'
            }
        }
        'remote access' {
            # Assessed from value_in_use. This option is restart-required (RR):
            # sp_configure + RECONFIGURE updates ConfiguredValue immediately, but
            # ValueInUse stays 1 until the Database Engine is restarted.
            if (Test-FlagOn $inUse) {
                $pendingRestart = (Test-HasValue $configured) -and -not (Test-FlagOn $configured)
                $detail = if ($pendingRestart) {
                    'remote access value_in_use=1 but configured value=0 (change pending SQL Server restart).'
                }
                else {
                    ("remote access value_in_use={0}; configured={1} (legacy remote servers / linked-server helper surface)." -f $inUse, $configured)
                }
                Add-Finding -Severity Warning -Category 'Surface Area' -Item $(if ($pendingRestart) { 'Remote access still in use (restart pending)' } else { 'Remote access enabled' }) `
                    -CheckId 'SA-07' -CisRefs 'CIS §2' `
                    -Detail ($detail + ' This does NOT block normal client logins (SSMS, apps, or this assessment over TCP/Windows/SQL auth).') `
                    -Why 'Warning because the remote access option only controls legacy SQL-to-SQL remote/linked stored-procedure execution paths—not whether you can connect as a client. CIS expects it off unless linked servers/log shipping need it.' `
                    -Recommendation @'
Safe to disable for client connectivity. It does not stop SSMS, applications, or this assessment tool from logging in.

Disable with:
  EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
  EXEC sp_configure 'remote access', 0; RECONFIGURE;
Then restart the SQL Server service (required for value_in_use to become 0).
In SSMS: Server Properties > Connections > clear "Allow remote connections to this server", then restart.

Keep enabled only if you depend on linked servers / certain log-shipping SSMS status jobs.
Client connectivity is controlled separately by TCP/IP, firewall/NSG, authentication, and encryption—not this option.
'@ `
                    -FurtherReading $Doc.RemoteAccess -EvidenceSection 'Surface Area'
            }
            elseif ((Test-HasValue $configured) -and (Test-FlagOn $configured) -and -not (Test-FlagOn $inUse)) {
                Add-Finding -Severity Info -Category 'Surface Area' -Item 'Remote access configured on but not in use' `
                    -CheckId 'SA-07' -CisRefs 'CIS §2' `
                    -Detail ("remote access configured={0}; value_in_use={1}." -f $configured, $inUse) `
                    -Why 'Info because the run value is already off; configured=1 will apply after the next restart unless corrected.' `
                    -Recommendation 'Set remote access to 0 before the next restart if linked servers/log shipping do not require it.' `
                    -FurtherReading $Doc.RemoteAccess -EvidenceSection 'Surface Area'
            }
        }
        'remote admin connections' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Info -Category 'Surface Area' -Item 'Remote admin connections enabled' `
                    -CheckId 'SA-08' -CisRefs 'CIS §2' `
                    -Detail 'remote admin connections = 1 (DAC allowed remotely).' `
                    -Why 'Info because remote DAC can help break-glass recovery but expands the privileged admin network surface.' `
                    -Recommendation 'Prefer local DAC only unless remote DAC is required and tightly firewalled.' `
                    -FurtherReading $Doc.SurfaceArea -EvidenceSection 'Surface Area'
            }
        }
        'external scripts enabled' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'External scripts enabled' `
                    -CheckId 'SA-09' -CisRefs 'CIS §2' `
                    -Detail 'external scripts enabled = 1 (R/Python/Java).' `
                    -Why 'Warning because external script runtimes increase host execution surface beyond T-SQL.' `
                    -Recommendation 'Disable if unused; restrict who can execute external scripts.' `
                    -FurtherReading $Doc.ExternalScripts -EvidenceSection 'Surface Area'
            }
        }
        'scan for startup procs' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'Surface Area' -Item 'Scan for startup procs' `
                    -CheckId 'SA-10' -CisRefs 'CIS §2' `
                    -Detail 'scan for startup procs is enabled.' `
                    -Why 'Warning because startup procedures run automatically at service start and are a persistence technique if abused.' `
                    -Recommendation 'Disable unless startup procedures are intentionally used and reviewed.' `
                    -FurtherReading $Doc.SurfaceArea -EvidenceSection 'Surface Area'
            }
        }
        'default trace enabled' {
            if (-not (Test-FlagOn $inUse)) {
                Add-Finding -Severity Warning -Category 'Auditing' -Item 'Default trace disabled' `
                    -CheckId 'AUD-01' -CisRefs 'CIS §5' `
                    -Detail 'default trace enabled = 0.' `
                    -Why 'Warning because disabling the default trace removes a low-overhead forensic breadcrumb trail unless replaced by Audit/XE.' `
                    -Recommendation 'Enable default trace or ensure equivalent Extended Events / Audit coverage.' `
                    -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration'
            }
        }
        'Database Mail XPs' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Info -Category 'Surface Area' -Item 'Database Mail XPs enabled' `
                    -CheckId 'SA-11' -CisRefs 'CIS §2' `
                    -Detail 'Database Mail XPs is enabled.' `
                    -Why 'Info because Database Mail is often legitimate, but SMTP profiles can still be abused for data exfiltration if misconfigured.' `
                    -Recommendation 'Confirm profiles/accounts are locked down and still required.' `
                    -FurtherReading $Doc.SurfaceArea -EvidenceSection 'Surface Area'
            }
        }
        'external rest endpoint enabled' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'AI / REST Egress' -Item 'External REST endpoint enabled' `
                    -CheckId 'AI-01' -CisRefs 'CIS 2025 §2 / §3.15' `
                    -Detail 'external rest endpoint enabled = 1.' `
                    -Why 'Warning because REST egress is a new loading-dock door for data exfiltration on SQL Server 2022/2025; keep off unless required.' `
                    -Recommendation 'Disable unless required; restrict EXECUTE on sp_invoke_external_rest_endpoint and prefer managed identity over API keys.' `
                    -FurtherReading $Doc.RestEndpoint -EvidenceSection 'Surface Area'
            }
        }
        'external AI runtimes enabled' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'AI / REST Egress' -Item 'External AI runtimes enabled' `
                    -CheckId 'AI-02' -CisRefs 'CIS 2025 / SQL 2025 AI' `
                    -Detail 'external AI runtimes enabled = 1.' `
                    -Why 'Warning because external AI runtimes can send query/context data outside the instance boundary.' `
                    -Recommendation 'Disable unless required; keep AI behind RLS/TDE/DDM/audit; never send prod PII to consumer AI.' `
                    -FurtherReading $Doc.RestEndpoint -EvidenceSection 'Surface Area'
            }
        }
        'allow polybase export' {
            if (Test-FlagOn $inUse) {
                Add-Finding -Severity Warning -Category 'AI / REST Egress' -Item 'PolyBase export allowed' `
                    -CheckId 'AI-03' -CisRefs 'Research egress / CIS §2' `
                    -Detail 'allow polybase export = 1.' `
                    -Why 'Warning because PolyBase export can push data out of the estate to external data sources.' `
                    -Recommendation 'Disable export unless governed; review which identities can push data.' `
                    -FurtherReading $Doc.SurfaceArea -EvidenceSection 'Surface Area'
            }
        }
    }
}

$sysadmins = @($Sections['Server Role Membership'] | Where-Object { $_.RoleName -eq 'sysadmin' })
if ($sysadmins.Count -gt 0) {
    $sysadminNames = @(Join-Affected ($sysadmins | ForEach-Object { [string]$_.MemberName }))
    $sysadminSeverity = if ($sysadmins.Count -gt 4) { 'Warning' } else { 'Info' }
    Add-Finding -Severity $sysadminSeverity -Category 'Privileges' -Item 'sysadmin membership' `
        -CheckId 'PRIV-01' -CisRefs 'CIS §3' `
        -Detail ("{0} principal(s) in sysadmin." -f $sysadmins.Count) `
        -Why ("{0} because every sysadmin member has unrestricted control of the instance; membership should be minimal and intentional." -f $sysadminSeverity) `
        -Recommendation 'Reduce sysadmin membership to break-glass / named DBA accounts only; use least-privilege roles elsewhere; prefer JIT/PAM for vendors.' `
        -FurtherReading $Doc.ServerRoles -EvidenceSection 'Server Role Membership' `
        -AffectedObjects $sysadminNames
}

$controlServer = @($Sections['Server Permissions'] | Where-Object {
        ([string]$_.PermissionName -eq 'CONTROL SERVER') -and ([string]$_.PermissionState -match 'GRANT')
    })
if ($controlServer.Count -gt 0) {
    $csNames = @(Join-Affected ($controlServer | ForEach-Object { [string]$_.GranteeName }))
    Add-Finding -Severity Warning -Category 'Privileges' -Item 'CONTROL SERVER granted' `
        -CheckId 'PRIV-02' -CisRefs 'CIS §3' `
        -Detail ("{0} GRANT of CONTROL SERVER found." -f $controlServer.Count) `
        -Why 'Warning because CONTROL SERVER is effectively instance-wide superuser rights outside fixed role membership.' `
        -Recommendation 'Revoke CONTROL SERVER from non-break-glass principals; prefer narrower server permissions.' `
        -FurtherReading $Doc.ServerRoles -EvidenceSection 'Server Permissions' `
        -AffectedObjects $csNames
}

$builtinLogins = @($Sections['Logins'] | Where-Object {
        (Test-FlagOn $_.BuiltinOrServicePrincipal) -and
        ([string]$_.LoginName -match 'BUILTIN\\Administrators|NT AUTHORITY\\SYSTEM') -and
        -not (Test-FlagOn $_.IsDisabled)
    })
if ($builtinLogins.Count -gt 0) {
    $builtinNames = @(Join-Affected ($builtinLogins | ForEach-Object { [string]$_.LoginName }))
    Add-Finding -Severity Warning -Category 'Authentication' -Item 'Builtin / local admin SQL login' `
        -CheckId 'AUTH-02' -CisRefs 'CIS §3' `
        -Detail ("{0} builtin/local system principal(s) present as SQL login(s)." -f $builtinLogins.Count) `
        -Why 'Warning because BUILTIN\Administrators / SYSTEM logins couple host admin rights to SQL access and violate least privilege.' `
        -Recommendation 'Remove BUILTIN\Administrators and similar local groups as SQL logins; use named Windows/Entra groups.' `
        -FurtherReading $Doc.AuthMode -EvidenceSection 'Logins' `
        -AffectedObjects $builtinNames
}

foreach ($login in @($Sections['Logins'])) {
    if ((Test-FlagOn $login.IsSa) -and -not (Test-FlagOn $login.IsDisabled)) {
        Add-Finding -Severity Warning -Category 'Authentication' -Item 'sa login enabled' `
            -CheckId 'AUTH-03' -CisRefs 'CIS §2 / §3' `
            -Detail 'The sa login exists and is not disabled.' `
            -Why 'Warning because the well-known sa principal is a frequent brute-force target when Mixed Mode is enabled.' `
            -Recommendation 'Disable sa (or rename + disable) when Windows auth / other admin logins are available.' `
            -FurtherReading $Doc.AuthMode -EvidenceSection 'Logins' `
            -AffectedObjects @('sa')
    }
    if ((Test-FlagOn $login.WeakPolicyFlag) -and -not (Test-FlagOn $login.IsDisabled)) {
        Add-Finding -Severity Warning -Category 'Authentication' -Item 'SQL login without password policy' `
            -CheckId 'PWD-01' -CisRefs 'CIS §4' `
            -Detail ("Login '{0}' has CHECK_POLICY off." -f $login.LoginName) `
            -Why 'Warning because CHECK_POLICY off allows weak or non-expiring SQL passwords that are easier to compromise.' `
            -Recommendation 'Enable CHECK_POLICY (and CHECK_EXPIRATION where appropriate) for SQL logins.' `
            -FurtherReading $Doc.PasswordPolicy -EvidenceSection 'Logins' `
            -AffectedObjects @([string]$login.LoginName)
    }
    if (($login.LoginType -eq 'SQL_LOGIN') -and -not (Test-FlagOn $login.IsDisabled) -and
        (Test-HasValue $login.IsExpirationChecked) -and -not (Test-FlagOn $login.IsExpirationChecked) -and
        -not (Test-FlagOn $login.WeakPolicyFlag)) {
        Add-Finding -Severity Warning -Category 'Authentication' -Item 'SQL login without password expiration' `
            -CheckId 'PWD-02' -CisRefs 'CIS §4' `
            -Detail ("Login '{0}' has CHECK_EXPIRATION off." -f $login.LoginName) `
            -Why 'Warning because passwords that never expire accumulate long-lived credential risk for SQL-authenticated accounts.' `
            -Recommendation 'Enable CHECK_EXPIRATION for SQL logins unless a documented service-account exception exists.' `
            -FurtherReading $Doc.PasswordPolicy -EvidenceSection 'Logins' `
            -AffectedObjects @([string]$login.LoginName)
    }
    if ((Test-FlagOn $login.IsSysadmin) -and ($login.LoginType -eq 'SQL_LOGIN') -and -not (Test-FlagOn $login.IsDisabled) -and -not (Test-FlagOn $login.IsSa)) {
        Add-Finding -Severity Warning -Category 'Privileges' -Item 'SQL login in sysadmin' `
            -CheckId 'PRIV-03' -CisRefs 'CIS §3' `
            -Detail ("SQL login '{0}' is a member of sysadmin." -f $login.LoginName) `
            -Why 'Warning because a standing SQL-authenticated sysadmin combines password-based auth with full instance control.' `
            -Recommendation 'Prefer Windows/Entra group-based DBA access; avoid standing SQL sysadmin logins.' `
            -FurtherReading $Doc.ServerRoles -EvidenceSection 'Logins' `
            -AffectedObjects @([string]$login.LoginName)
    }
}

foreach ($db in @($Sections['Encryption and TDE'])) {
    if ((Test-FlagOn $db.Trustworthy) -and $db.DatabaseName -notin @('msdb')) {
        $owner = if (Test-HasValue $db.OwnerLoginName) { [string]$db.OwnerLoginName } else { '(unknown owner)' }
        Add-Finding -Severity Critical -Category 'Database Security' -Item 'TRUSTWORTHY enabled' `
            -CheckId 'DB-01' -CisRefs 'CIS §2' `
            -Detail ("Database '{0}' has TRUSTWORTHY ON (owner={1})." -f $db.DatabaseName, $owner) `
            -Why 'Critical because TRUSTWORTHY lets code in that database be trusted by SQL Server; with a privileged DB owner this is a classic path to escalate from database control to instance-level rights (impersonation/module signing abuse).' `
            -Recommendation 'Disable TRUSTWORTHY unless a documented elevation scenario requires it; review owner privileges.' `
            -FurtherReading $Doc.Trustworthy -EvidenceSection 'Encryption and TDE' `
            -AffectedObjects @("DB:$($db.DatabaseName)", "Owner:$owner")
    }
    if ($db.DatabaseId -gt 4 -and -not (Test-FlagOn $db.TdeEnabled)) {
        Add-Finding -Severity Info -Category 'Encryption' -Item 'TDE not enabled' `
            -CheckId 'ENC-01' -CisRefs 'CIS §7' `
            -Detail ("User database '{0}' is not encrypted with TDE." -f $db.DatabaseName) `
            -Why 'Info because absence of TDE is not always a defect (other encryption may exist), but sensitive databases should encrypt data at rest.' `
            -Recommendation 'Enable TDE (or equivalent) for databases with sensitive data at rest; pair with encrypted backups.' `
            -FurtherReading $Doc.Tde -EvidenceSection 'Encryption and TDE' `
            -AffectedObjects @("DB:$($db.DatabaseName)")
    }
    if ((Test-FlagOn $db.DbChaining) -and $db.DatabaseId -gt 4) {
        Add-Finding -Severity Warning -Category 'Database Security' -Item 'DB ownership chaining on' `
            -CheckId 'DB-02' -CisRefs 'CIS §2' `
            -Detail ("Database '{0}' has DB_CHAINING ON." -f $db.DatabaseName) `
            -Why 'Warning because database-level ownership chaining can hide cross-object permission checks inside the database boundary.' `
            -Recommendation 'Disable DB_CHAINING unless intentionally used between trusted databases.' `
            -FurtherReading $Doc.Chaining -EvidenceSection 'Encryption and TDE' `
            -AffectedObjects @("DB:$($db.DatabaseName)")
    }
}

foreach ($cert in @($Sections['Certificates'])) {
    $objectType = [string](Get-ObjectPropertyValue -Object $cert -Name 'ObjectType')
    if ($objectType -ne 'Certificate') {
        # Asymmetric/symmetric keys do not expire the same way; only score weak length below.
        if ([string](Get-ObjectPropertyValue -Object $cert -Name 'KeyStrengthHint') -eq 'Weak') {
            $keyLabel = "{0}:{1}" -f $objectType, (Get-ObjectPropertyValue -Object $cert -Name 'ObjectName')
            $minBits = if ($objectType -eq 'SymmetricKey') { 128 } else { 2048 }
            Add-Finding -Severity Warning -Category 'Encryption' -Item 'Weak key length' `
                -CheckId 'ENC-02' -CisRefs 'CIS §7' `
                -Detail ("{0} '{1}' key_length={2} algorithm={3} (minimum recommended {4})." -f `
                    $objectType, (Get-ObjectPropertyValue -Object $cert -Name 'ObjectName'), `
                    (Get-ObjectPropertyValue -Object $cert -Name 'KeyLength'), `
                    (Get-ObjectPropertyValue -Object $cert -Name 'AlgorithmDesc'), $minBits) `
                -Why 'Warning because short keys weaken at-rest encryption relative to modern baseline expectations (AES-128+ / RSA-2048+).' `
                -Recommendation 'Only recreate keys that are still required. Unused lab keys can be dropped after confirming nothing depends on them.' `
                -FurtherReading $Doc.Certificates -EvidenceSection 'Certificates' `
                -AffectedObjects @($keyLabel)
        }
        continue
    }

    $status = [string](Get-ObjectPropertyValue -Object $cert -Name 'ExpiryStatus')
    $certName = [string](Get-ObjectPropertyValue -Object $cert -Name 'ObjectName')
    $certLabel = "Certificate:$certName"
    $inUse = Test-FlagOn (Get-ObjectPropertyValue -Object $cert -Name 'IsInUseHint')
    $usageBits = @()
    if (Test-FlagOn (Get-ObjectPropertyValue -Object $cert -Name 'UsedByTde')) { $usageBits += 'TDE' }
    if (Test-FlagOn (Get-ObjectPropertyValue -Object $cert -Name 'UsedForServiceBrokerDialog')) { $usageBits += 'ServiceBroker' }
    $usageText = if ($usageBits.Count -gt 0) { ($usageBits -join ', ') } else { 'no TDE/Service Broker usage detected in master' }
    $days = $null
    $daysRaw = Get-ObjectPropertyValue -Object $cert -Name 'DaysUntilExpiry'
    if (Test-HasValue $daysRaw) { $days = [int]$daysRaw }

    $envLabel = [string]$EnvContext.Label
    $prodCerts = [bool]$EnvContext.EnforceProdCerts

    if ($status -eq 'Expired') {
        $sev = Get-CertificateExpirySeverity -Kind Expired -InUse:$inUse -DaysUntilExpiry $days -EnforceProdCerts:$prodCerts
        $item = if ($sev -eq 'Critical') {
            'In-use certificate expired (Production/UAT-grade)'
        }
        elseif (-not $prodCerts) {
            'Expired certificate on Development-class instance'
        }
        elseif ($inUse) {
            'In-use certificate expired'
        }
        else {
            'Unused/expired certificate present'
        }

        $why = if ($sev -eq 'Critical') {
            ("Critical because this is a {0} instance and certificate '{1}' appears tied to {2}. On Production/UAT with Standard/Enterprise licensing, an expired in-use cert can block TDE restore/DR, encrypted backup recovery, or Service Broker—immediate operational and security impact." -f $envLabel, $certName, $usageText)
        }
        elseif (-not $prodCerts) {
            ("Warning (not Critical) because edition/environment is classified as {0}. Expired database certificates are common on Developer/Express labs; they are hygiene debt unless tied to live TDE/Service Broker. Re-run with -p if this host is actually Production/UAT." -f $envLabel)
        }
        else {
            ("Warning because certificate '{0}' is expired but no TDE/Service Broker usage was detected in master. Still clean up or document it so operators do not assume it is valid for restore/encryption work." -f $certName)
        }

        $rec = if ($sev -eq 'Critical') {
            'Rotate/replace now: create a new certificate, rebind TDE/Service Broker dependents, securely back up cert+private key, then retire the expired cert. Do not leave Production/UAT on expired in-use key material.'
        }
        elseif (-not $prodCerts) {
            'Development-class scoring: prefer dropping unused expired certs after confirming no dependents. Create a new certificate only if something still needs it. Re-run with -p for full Production/UAT Critical severity.'
        }
        else {
            'Confirm nothing depends on it (TDE, encrypted backups, Service Broker, mirroring/AG). If unused, drop after backing up master; if required, rotate. sys.certificates entries are not the Windows TLS cert used for client Force Encryption.'
        }

        Add-Finding -Severity $sev -Category 'Certificates' -Item $item `
            -CheckId 'CERT-01' -CisRefs 'CIS §7' `
            -Detail ("Certificate '{0}' expired on {1}. Usage hint: {2}. Environment: {3}." -f `
                $certName, (Get-ObjectPropertyValue -Object $cert -Name 'ExpiryDate'), $usageText, $envLabel) `
            -Why $why `
            -Recommendation $rec `
            -FurtherReading $Doc.Certificates -EvidenceSection 'Certificates' `
            -AffectedObjects @($certLabel, $envLabel)
    }
    elseif ($null -ne $days -and $days -ge 0 -and (
            $status -in @('ExpiringWithin7Days', 'ExpiringWithin15Days', 'ExpiringWithin30Days', 'ExpiringWithin60Days', 'ExpiringSoon') -or
            $days -le [Math]::Max($CertExpiryWarnDays, 60))) {
        $sev = Get-CertificateExpirySeverity -Kind Expiring -InUse:$inUse -DaysUntilExpiry $days -EnforceProdCerts:$prodCerts
        $tier = if ($days -le 7) { '7' } elseif ($days -le 15) { '15' } elseif ($days -le 30) { '30' } else { '60' }
        $why = if ($sev -eq 'Critical') {
            ("Critical because this is a {0} instance, the certificate is in use ({1}), and expiry is within {2} days—rotation must complete before dependents fail." -f $envLabel, $usageText, $tier)
        }
        elseif (-not $prodCerts) {
            ("{0} because Development-class instances cap certificate expiry below Critical; still plan cleanup/rotation if the cert is required." -f $sev)
        }
        else {
            ("{0} because expiry is within {1} days (usage: {2}) on a Production/UAT-grade instance." -f $sev, $tier, $usageText)
        }

        Add-Finding -Severity $sev -Category 'Certificates' -Item ("Certificate expiring within {0} days" -f $tier) `
            -CheckId 'CERT-02' -CisRefs 'CIS §7 / cert lifecycle' `
            -Detail ("Certificate '{0}' expires in {1} day(s) ({2}). Usage hint: {3}. Environment: {4}." -f `
                $certName, $days, (Get-ObjectPropertyValue -Object $cert -Name 'ExpiryDate'), $usageText, $envLabel) `
            -Why $why `
            -Recommendation $(if ($inUse -and $prodCerts) {
                    'Rotate before expiry and verify TDE/endpoint/Service Broker dependents. Keep a secure backup of the certificate and private key.'
                }
                elseif (-not $prodCerts) {
                    'Dev-class host: clean up unused certs or rotate only if still required. Re-run with -p for Production/UAT Critical thresholds.'
                }
                else {
                    'If unused, schedule cleanup instead of renewal. If required, rotate before expiry.'
                }) `
            -FurtherReading $Doc.Certificates -EvidenceSection 'Certificates' `
            -AffectedObjects @($certLabel, $envLabel)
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
            -CheckId 'NET-01' -CisRefs 'CIS §2 / network' `
            -Detail ("Linked server mapping(s) with RPC Out enabled: {0}" -f $rpcOut.Count) `
            -Why 'Warning because RPC Out allows remote procedure execution through the linked server and can become a lateral-movement path.' `
            -Recommendation 'Disable RPC Out unless required; use constrained remote credentials.' `
            -FurtherReading $Doc.LinkedServers -EvidenceSection 'Linked Servers' `
            -AffectedObjects $rpcNames
    }
    else {
        $lsNames = @(Join-Affected ($linked | Select-Object -ExpandProperty LinkedServerName -Unique))
        Add-Finding -Severity Info -Category 'Network' -Item 'Linked servers present' `
            -CheckId 'NET-02' -CisRefs 'CIS §2 / network' `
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
        -CheckId 'AC-01' -CisRefs 'CIS §3' `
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
            -CheckId 'AC-02' -CisRefs 'CIS §3' `
            -Detail ("guest has CONNECT in database '{0}'." -f $g.DatabaseName) `
            -Why 'Warning because an enabled guest user lets any login with database visibility connect without an explicit user mapping.' `
            -Recommendation 'REVOKE CONNECT FROM guest in user databases.' `
            -FurtherReading $Doc.Principals -EvidenceSection 'Database Principals' `
            -AffectedObjects @("guest @ $($g.DatabaseName)")
    }
}

$publicGrants = @($Sections['Public Permissions'])
if ($publicGrants.Count -gt 0) {
    $pubNames = @(Join-Affected ($publicGrants | ForEach-Object {
                "{0}: {1} on {2}" -f $_.DatabaseName, $_.PermissionName, $_.SecurableName
            }))
    Add-Finding -Severity Warning -Category 'Access Control' -Item 'public role grants on user securables' `
        -CheckId 'AC-03' -CisRefs 'CIS §3' `
        -Detail ("{0} non-default public permission(s) on user securables." -f $publicGrants.Count) `
        -Why 'Warning because grants to public widen access to every database principal and often bypass intentional authorization.' `
        -Recommendation 'Revoke unnecessary public grants; grant explicitly to application roles/users instead.' `
        -FurtherReading $Doc.Principals -EvidenceSection 'Public Permissions' `
        -AffectedObjects $pubNames
}

$dbOwners = @($Sections['Database Role Members'] | Where-Object {
        $_.RoleName -eq 'db_owner' -and $_.MemberName -notin @('dbo', 'INFORMATION_SCHEMA', 'sys')
    })
if ($dbOwners.Count -gt 0) {
    $dboNames = @(Join-Affected ($dbOwners | ForEach-Object { "{0} @ {1}" -f $_.MemberName, $_.DatabaseName }))
    Add-Finding -Severity Warning -Category 'Privileges' -Item 'Non-dbo db_owner members' `
        -CheckId 'PRIV-04' -CisRefs 'CIS §3 / least privilege' `
        -Detail ("{0} non-dbo principal(s) in db_owner." -f $dbOwners.Count) `
        -Why 'Warning because application/ETL accounts in db_owner exceed least privilege and increase blast radius after credential theft.' `
        -Recommendation 'Remove standing db_owner from apps; use narrower roles (db_datareader/writer, custom) and separate backup/audit identities.' `
        -FurtherReading $Doc.ServerRoles -EvidenceSection 'Database Role Members' `
        -AffectedObjects $dboNames
}

$auditRows = @($Sections['Audit Configuration'])
$serverAudits = @($auditRows | Where-Object { $_.AuditObjectType -eq 'ServerAudit' })
if ($serverAudits.Count -eq 0) {
    Add-Finding -Severity Warning -Category 'Auditing' -Item 'No SQL Server Audit configured' `
        -CheckId 'AUD-02' -CisRefs 'CIS §5' `
        -Detail 'No rows returned for sys.server_audits (or collector lacked permission).' `
        -Why 'Warning because without SQL Audit (or equivalent), privilege changes and sensitive access may go undetected.' `
        -Recommendation 'Configure SQL Server Audit for failed and successful logins, permission changes, and sensitive access; ship logs off-host.' `
        -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration'
}
else {
    $disabledAudits = @($serverAudits | Where-Object { -not (Test-FlagOn $_.IsEnabled) })
    if ($disabledAudits.Count -gt 0 -and $disabledAudits.Count -eq $serverAudits.Count) {
        $auditNames = @(Join-Affected ($serverAudits | ForEach-Object { [string]$_.AuditName }))
        Add-Finding -Severity Warning -Category 'Auditing' -Item 'SQL Server Audit present but disabled' `
            -CheckId 'AUD-02' -CisRefs 'CIS §5' `
            -Detail ("{0} server audit object(s) found; none enabled." -f $serverAudits.Count) `
            -Why 'Warning because audit objects that exist but are disabled provide no detection value.' `
            -Recommendation 'Enable at least one server audit and matching audit specification.' `
            -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration' `
            -AffectedObjects $auditNames
    }
}
$c2 = Get-FirstObject -Items @(
    $auditRows | Where-Object {
        [string](Get-ObjectPropertyValue -Object $_ -Name 'AuditObjectType') -eq 'C2AuditMode' -and
        (Test-FlagOn (Get-ObjectPropertyValue -Object $_ -Name 'IsEnabled'))
    }
)
if ($null -ne $c2) {
    Add-Finding -Severity Info -Category 'Auditing' -Item 'C2 audit mode enabled' `
        -CheckId 'AUD-03' -CisRefs 'CIS §5' `
        -Detail 'c2 audit mode is enabled (legacy, high overhead).' `
        -Why 'Info because C2 is legacy and expensive; modern deployments should prefer SQL Server Audit / Extended Events.' `
        -Recommendation 'Prefer SQL Server Audit / Extended Events over C2 audit mode.' `
        -FurtherReading $Doc.Audit -EvidenceSection 'Audit Configuration'
}

foreach ($la in @($Sections['Login Audit and Error Logs'])) {
    if ([string]$la.SettingType -eq 'LoginAuditLevel') {
        $level = 0
        if (Test-HasValue $la.SettingValue) { $level = [int]$la.SettingValue }
        if ($level -ne 3) {
            $sev = if ($level -eq 0) { 'Warning' } else { 'Info' }
            Add-Finding -Severity $sev -Category 'Auditing' -Item 'Login auditing not capturing both outcomes' `
                -CheckId 'AUD-04' -CisRefs 'CIS §5' `
                -Detail ("Login AuditLevel={0} ({1})." -f $level, $la.SettingDesc) `
                -Why ("{0} because CIS/research guidance expects both failed and successful logins for detection and forensics." -f $sev) `
                -Recommendation 'Set login auditing to Both failed and successful logins (AuditLevel=3).' `
                -FurtherReading $Doc.LoginAudit -EvidenceSection 'Login Audit and Error Logs'
        }
    }
    elseif ([string]$la.SettingType -eq 'NumErrorLogs') {
        $num = 0
        if (Test-HasValue $la.SettingValue) { $num = [int]$la.SettingValue }
        if ($num -lt 12) {
            Add-Finding -Severity Warning -Category 'Auditing' -Item 'Error log retention below 12' `
                -CheckId 'AUD-05' -CisRefs 'CIS §5' `
                -Detail ("NumErrorLogs={0} (CIS expects >= 12)." -f $num) `
                -Why 'Warning because short error-log retention reduces forensic window for security incidents.' `
                -Recommendation 'Configure at least 12 error log files and cycle regularly.' `
                -FurtherReading $Doc.ErrorLogs -EvidenceSection 'Login Audit and Error Logs'
        }
    }
}

$externalJobs = @($Sections['Agent Jobs'] | Where-Object { Test-FlagOn $_.IsExternalStep })
if ($externalJobs.Count -gt 0) {
    $jobActors = @(Join-Affected ($externalJobs | ForEach-Object {
                "Job:$($_.JobName) | Owner:$($_.OwnerLogin) | Step:$($_.StepName) ($($_.Subsystem))"
            }))
    Add-Finding -Severity Warning -Category 'Agent' -Item 'External Agent job steps' `
        -CheckId 'AGT-01' -CisRefs 'CIS §2 / Agent' `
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
        -CheckId 'AGT-02' -CisRefs 'CIS §2 / Agent' `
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
                -CheckId 'TLS-01' -CisRefs 'CIS §7' `
                -Detail ("Endpoint '{0}' ({1}) has encryption disabled." -f $ep.EndpointName, $ep.EndpointType) `
                -Why 'Warning because unencrypted database-mirroring / Service Broker traffic can expose credentials and data in transit.' `
                -Recommendation 'Enable encryption on mirroring / Service Broker / AG endpoints; prefer TLS 1.2+ / TDS 8.0 Strict where supported.' `
                -FurtherReading $Doc.Endpoints -EvidenceSection 'Endpoints' `
                -AffectedObjects @([string]$ep.EndpointName)
        }
    }
}

$recentBackups = @($Sections['Backup Encryption'] | Where-Object { [string]$_.BackupTypeCode -in @('D', 'I', 'L') })
$unencryptedBackups = @($recentBackups | Where-Object { -not (Test-FlagOn $_.IsEncrypted) })
if ($recentBackups.Count -eq 0) {
    Add-Finding -Severity Warning -Category 'Backup / Recovery' -Item 'No recent full/diff/log backups found' `
        -CheckId 'BK-01' -CisRefs 'CIS §7 / ransomware resilience' `
        -Detail 'No full/differential/log backup rows in msdb for the last 30 days (or collector lacked permission).' `
        -Why 'Warning because absence of recent backup history is a recovery-risk signal, not a Pass for encryption controls.' `
        -Recommendation 'Confirm backup jobs are running, history is retained in msdb, and backups are encrypted to protected targets.' `
        -FurtherReading $Doc.BackupEncrypt -EvidenceSection 'Backup Encryption'
}
elseif ($unencryptedBackups.Count -gt 0) {
    $bkNames = @(Join-Affected ($unencryptedBackups | ForEach-Object {
                "{0} ({1} @ {2})" -f $_.DatabaseName, $_.BackupType, $_.BackupFinishDate
            }))
    Add-Finding -Severity Warning -Category 'Backup / Recovery' -Item 'Unencrypted recent backups' `
        -CheckId 'BK-01' -CisRefs 'CIS §7 / ransomware resilience' `
        -Detail ("{0} full/diff/log backup(s) in the last 30 days without encryption." -f $unencryptedBackups.Count) `
        -Why 'Warning because unencrypted backups are a common ransomware/theft target and bypass TDE when restored elsewhere.' `
        -Recommendation 'Enable backup encryption; store copies on immutable/WORM targets with a separate backup admin identity.' `
        -FurtherReading $Doc.BackupEncrypt -EvidenceSection 'Backup Encryption' `
        -AffectedObjects $bkNames
}
$urlBackups = @($Sections['Backup Encryption'] | Where-Object { Test-FlagOn $_.IsUrlBackup })
if ($urlBackups.Count -gt 0) {
    $urlNames = @(Join-Affected ($urlBackups | ForEach-Object { [string]$_.PhysicalDeviceName }))
    Add-Finding -Severity Info -Category 'Backup / Recovery' -Item 'URL / cloud backups present' `
        -CheckId 'BK-02' -CisRefs 'SQL 2025 immutable backup patterns' `
        -Detail ("{0} backup(s) target HTTP(S)/URL devices." -f $urlBackups.Count) `
        -Why 'Info to highlight cloud backup paths that should use managed identity and immutable storage where available.' `
        -Recommendation 'Prefer managed identity for BACKUP TO URL; enable immutable Azure storage / object lock; prove restore in a clean room.' `
        -FurtherReading $Doc.BackupEncrypt -EvidenceSection 'Backup Encryption' `
        -AffectedObjects $urlNames
}

$aeKeys = @($Sections['Always Encrypted'])
if ($aeKeys.Count -eq 0 -and @($TargetDatabases).Count -gt 0) {
    Add-Finding -Severity Info -Category 'Encryption' -Item 'No Always Encrypted keys inventoried' `
        -CheckId 'ENC-03' -CisRefs 'CIS §7 / selective AE' `
        -Detail 'No column master/encryption keys found in assessed databases.' `
        -Why 'Info because Always Encrypted is selective: absence is fine unless crown-jewel columns require client-side encryption.' `
        -Recommendation 'For highly sensitive columns, evaluate Always Encrypted (enclaves where needed) alongside TDE/DDM/RLS.' `
        -FurtherReading $Doc.AlwaysEnc -EvidenceSection 'Always Encrypted'
}
elseif ($aeKeys.Count -gt 0) {
    $aeNames = @(Join-Affected ($aeKeys | ForEach-Object { "{0}:{1} @ {2}" -f $_.KeyType, $_.KeyName, $_.DatabaseName }))
    Add-Finding -Severity Info -Category 'Encryption' -Item 'Always Encrypted keys present' `
        -CheckId 'ENC-03' -CisRefs 'CIS §7' `
        -Detail ("{0} Always Encrypted key object(s) inventoried." -f $aeKeys.Count) `
        -Why 'Info to document column-encryption key material for crown-jewel data protection reviews.' `
        -Recommendation 'Confirm key store providers, rotation, and that applications use AE correctly.' `
        -FurtherReading $Doc.AlwaysEnc -EvidenceSection 'Always Encrypted' `
        -AffectedObjects $aeNames
}

$dataProtection = @($Sections['Data Protection'])
if ($dataProtection.Count -eq 0 -and @($TargetDatabases).Count -gt 0) {
    Add-Finding -Severity Info -Category 'Data Protection' -Item 'No RLS/DDM/ledger objects found' `
        -CheckId 'DP-01' -CisRefs 'CIS §6/§7 complementary' `
        -Detail 'No row-level security policies, masked columns, or ledger tables were returned for assessed databases.' `
        -Why 'Info because these controls are complementary; absence may be acceptable depending on data sensitivity and app design.' `
        -Recommendation 'Consider RLS/DDM for multi-tenant or sensitive columns; ledger where integrity of history matters (e.g. AI chat/feedback).' `
        -FurtherReading $Doc.Rls -EvidenceSection 'Data Protection'
}
else {
    $rls = @($dataProtection | Where-Object { $_.ControlType -eq 'RowLevelSecurity' -and -not (Test-FlagOn $_.IsEnabled) })
    if ($rls.Count -gt 0) {
        $rlsNames = @(Join-Affected ($rls | ForEach-Object { "{0}.{1} @ {2}" -f $_.SchemaName, $_.ObjectName, $_.DatabaseName }))
        Add-Finding -Severity Warning -Category 'Data Protection' -Item 'RLS policy disabled' `
            -CheckId 'DP-02' -CisRefs 'CIS §6 complementary' `
            -Detail ("{0} security policy object(s) exist but are disabled." -f $rls.Count) `
            -Why 'Warning because disabled RLS policies provide no tenant/row authorization boundary.' `
            -Recommendation 'Enable required policies or remove unused ones.' `
            -FurtherReading $Doc.Rls -EvidenceSection 'Data Protection' `
            -AffectedObjects $rlsNames
    }
    $dpSummary = @($dataProtection | Group-Object ControlType | ForEach-Object { "{0}={1}" -f $_.Name, $_.Count }) -join '; '
    if ($dataProtection.Count -gt 0) {
        Add-Finding -Severity Info -Category 'Data Protection' -Item 'Data-centric controls inventoried' `
            -CheckId 'DP-01' -CisRefs 'CIS §6/§7 complementary' `
            -Detail $dpSummary `
            -Why 'Info to inventory RLS/DDM/ledger posture for authorization and integrity reviews.' `
            -Recommendation 'Keep controls aligned with tenant boundaries and sensitive-column policy.' `
            -FurtherReading $Doc.Rls -EvidenceSection 'Data Protection'
    }
}

$aiRest = @($Sections['AI REST Egress'])
$restPerms = @($aiRest | Where-Object { $_.ObjectType -in @('RestEndpointPermission', 'ServerExternalEndpoint') })
if ($restPerms.Count -gt 0) {
    $restNames = @(Join-Affected ($restPerms | ForEach-Object {
                "{0}: {1} -> {2}" -f $_.ObjectType, $_.GranteeName, $_.ObjectName
            }))
    Add-Finding -Severity Warning -Category 'AI / REST Egress' -Item 'REST/external endpoint execute rights' `
        -CheckId 'AI-04' -CisRefs 'CIS 2025 §3.15' `
        -Detail ("{0} EXECUTE / EXECUTE ANY EXTERNAL ENDPOINT grant(s) found." -f $restPerms.Count) `
        -Why 'Warning because CIS 3.15 treats sp_invoke_external_rest_endpoint as a data-egress control that must be least-privileged.' `
        -Recommendation 'Revoke from non-trusted principals; require EXECUTE ANY EXTERNAL ENDPOINT only for approved identities; prefer managed identity.' `
        -FurtherReading $Doc.RestEndpoint -EvidenceSection 'AI REST Egress' `
        -AffectedObjects $restNames
}
$httpModels = @($aiRest | Where-Object {
        $_.ObjectType -eq 'ExternalModel' -and [string]$_.HardeningHint -eq 'Review'
    })
if ($httpModels.Count -gt 0) {
    $modelNames = @(Join-Affected ($httpModels | ForEach-Object { "{0} ({1})" -f $_.ObjectName, $_.EndpointUri }))
    Add-Finding -Severity Warning -Category 'AI / REST Egress' -Item 'External model endpoint not HTTPS' `
        -CheckId 'AI-05' -CisRefs 'SQL 2025 AI egress' `
        -Detail ("{0} external model(s) do not use https:// endpoints." -f $httpModels.Count) `
        -Why 'Warning because non-HTTPS model endpoints expose prompts/data in transit to AI runtimes.' `
        -Recommendation 'Use HTTPS-only model endpoints and managed identity instead of API keys.' `
        -FurtherReading $Doc.RestEndpoint -EvidenceSection 'AI REST Egress' `
        -AffectedObjects $modelNames
}
$models = @($aiRest | Where-Object { $_.ObjectType -eq 'ExternalModel' })
if ($models.Count -gt 0 -and $httpModels.Count -eq 0) {
    $modelOk = @(Join-Affected ($models | ForEach-Object { [string]$_.ObjectName }))
    Add-Finding -Severity Info -Category 'AI / REST Egress' -Item 'External models registered' `
        -CheckId 'AI-06' -CisRefs 'SQL 2025 AI' `
        -Detail ("{0} external model object(s) registered." -f $models.Count) `
        -Why 'Info to inventory AI model endpoints that can leave the SQL security boundary.' `
        -Recommendation 'Least-privilege CREATE EXTERNAL MODEL; audit usage; keep prod PII out of consumer AI.' `
        -FurtherReading $Doc.RestEndpoint -EvidenceSection 'AI REST Egress' `
        -AffectedObjects $modelOk
}

$entraLogins = @($Sections['Logins'] | Where-Object {
        [string]$_.LoginType -match 'EXTERNAL'
    })
if ($entraLogins.Count -gt 0) {
    $entraNames = @(Join-Affected ($entraLogins | ForEach-Object { [string]$_.LoginName }))
    Add-Finding -Severity Info -Category 'Authentication' -Item 'Entra / external identity logins present' `
        -CheckId 'AUTH-04' -CisRefs 'CIS §3 / SQL 2025 MI' `
        -Detail ("{0} EXTERNAL_* login(s) inventoried." -f $entraLogins.Count) `
        -Why 'Info because Entra/managed-identity style principals are preferred over SQL passwords for inbound and outbound Azure access.' `
        -Recommendation 'Prefer managed identity over SAS/API keys for Storage, Key Vault, AI, and backup-to-URL scenarios.' `
        -FurtherReading $Doc.AuthMode -EvidenceSection 'Logins' `
        -AffectedObjects $entraNames
}

# --- TCP listeners / default ports / all-interfaces binding ---
$tcpListeners = @($Sections['TCP Listeners'])
if ($tcpListeners.Count -eq 0) {
    Add-Finding -Severity Info -Category 'Network' -Item 'TCP listeners not collected' `
        -CheckId 'NET-05' -CisRefs 'CIS §2 / research network' `
        -Detail 'dm_tcp_listener_states returned no rows (permission/version gap or non-TCP endpoint).' `
        -Why 'Info because network exposure cannot be auto-scored without listener inventory; treat as manual verification.' `
        -Recommendation 'Confirm VIEW SERVER STATE and review SQL ports/firewall/NSG manually.' `
        -FurtherReading $Doc.Listeners -EvidenceSection 'TCP Listeners'
}
$defaultPortListeners = @($tcpListeners | Where-Object { Test-FlagOn $_.IsDefaultSqlPort })
if ($defaultPortListeners.Count -gt 0) {
    $portLabels = @(Join-Affected ($defaultPortListeners | ForEach-Object {
                "{0}:{1} ({2})" -f $(if (Test-HasValue $_.IpAddress) { $_.IpAddress } else { '*' }), $_.Port, $_.StateDesc
            }))
    Add-Finding -Severity Warning -Category 'Network' -Item 'Default SQL port listener (1433/1434)' `
        -CheckId 'NET-03' -CisRefs 'CIS §2 / research network' `
        -Detail ("{0} listener(s) on default SQL ports." -f $defaultPortListeners.Count) `
        -Why 'Warning because default ports are widely scanned; reachability denial and segmentation matter more than obscurity, but non-default ports still reduce noise.' `
        -Recommendation 'Prefer non-default ports where operationally feasible; more importantly deny public 1433/1434 via host firewall/NSG and segment app→DB.' `
        -FurtherReading $Doc.Listeners -EvidenceSection 'TCP Listeners' `
        -AffectedObjects $portLabels
}
$allIfaceListeners = @($tcpListeners | Where-Object { Test-FlagOn $_.ListensOnAllInterfaces })
if ($allIfaceListeners.Count -gt 0) {
    $ifaceLabels = @(Join-Affected ($allIfaceListeners | ForEach-Object {
                "port {0} on {1}" -f $_.Port, $(if (Test-HasValue $_.IpAddress) { $_.IpAddress } else { 'all-interfaces' })
            }))
    Add-Finding -Severity Warning -Category 'Network' -Item 'SQL listening on all interfaces' `
        -CheckId 'NET-04' -CisRefs 'CIS §2 / research network' `
        -Detail ("{0} listener(s) bind to 0.0.0.0 / :: / all interfaces." -f $allIfaceListeners.Count) `
        -Why 'Warning because binding on all interfaces increases exposure if host firewall/NSG rules are incomplete.' `
        -Recommendation 'Bind to private IPs where possible; enforce host firewall/NSG deny-by-default for public paths.' `
        -FurtherReading $Doc.Listeners -EvidenceSection 'TCP Listeners' `
        -AffectedObjects $ifaceLabels
}
elseif ($tcpListeners.Count -gt 0) {
    Add-Finding -Severity Info -Category 'Network' -Item 'TCP listeners inventoried' `
        -CheckId 'NET-05' -CisRefs 'CIS §2 / research network' `
        -Detail ("{0} TCP listener row(s) collected from dm_tcp_listener_states." -f $tcpListeners.Count) `
        -Why 'Info to document SQL network surface for reachability reviews.' `
        -Recommendation 'Confirm listeners are private-only and not reachable from the public internet.' `
        -FurtherReading $Doc.Listeners -EvidenceSection 'TCP Listeners'
}

# --- Force Encryption / HideInstance / TDS Strict (registry) ---
$forceRows = @($Sections['Force Encryption'])
$forceEnc = Get-FirstObject -Items @(
    $forceRows | Where-Object { [string](Get-ObjectPropertyValue -Object $_ -Name 'ValueName') -eq 'ForceEncryption' }
)
if ($null -ne $forceEnc) {
    if (Test-FlagOn (Get-ObjectPropertyValue -Object $forceEnc -Name 'ValueData')) {
        Add-Finding -Severity Info -Category 'TLS / Endpoints' -Item 'Force Encryption enabled' `
            -CheckId 'TLS-02' -CisRefs 'CIS §7' `
            -Detail 'SuperSocketNetLib ForceEncryption = 1.' `
            -Why 'Info because forced encryption is the desired server-side posture; clients must still validate CA certs (TrustServerCertificate=False).' `
            -Recommendation 'Keep Force Encryption on; deploy CA cert with correct SAN; prefer TLS 1.2+ / TDS 8.0 Strict where supported.' `
            -FurtherReading $Doc.ForceEncrypt -EvidenceSection 'Force Encryption'
    }
    else {
        Add-Finding -Severity Warning -Category 'TLS / Endpoints' -Item 'Force Encryption disabled' `
            -CheckId 'TLS-02' -CisRefs 'CIS §7' `
            -Detail 'SuperSocketNetLib ForceEncryption = 0 (or not forced).' `
            -Why 'Warning because clients may connect without encrypting TDS traffic unless they opt in.' `
            -Recommendation 'Enable Force Encryption; install a CA certificate; require Encrypt=True and TrustServerCertificate=False on clients.' `
            -FurtherReading $Doc.ForceEncrypt -EvidenceSection 'Force Encryption'
    }
}
elseif ($forceRows.Count -eq 0) {
    Add-Finding -Severity Info -Category 'TLS / Endpoints' -Item 'Force Encryption not readable' `
        -CheckId 'TLS-02' -CisRefs 'CIS §7' `
        -Detail 'No ForceEncryption registry rows returned (permission/version gap or non-Windows host path).' `
        -Why 'Info because encryption-in-transit must still be verified via Configuration Manager / host checks when DMV data is unavailable.' `
        -Recommendation 'Manually confirm Force Encryption and TLS certificate in SQL Server Configuration Manager / host registry.' `
        -FurtherReading $Doc.ForceEncrypt -EvidenceSection 'Force Encryption'
}

$forceStrict = Get-FirstObject -Items @(
    $forceRows | Where-Object { [string](Get-ObjectPropertyValue -Object $_ -Name 'ValueName') -eq 'ForceStrict' }
)
if ($null -ne $forceStrict -and (Test-FlagOn (Get-ObjectPropertyValue -Object $forceStrict -Name 'ValueData'))) {
    Add-Finding -Severity Info -Category 'TLS / Endpoints' -Item 'Force Strict (TDS 8.0) enabled' `
        -CheckId 'TLS-03' -CisRefs 'CIS §7 / TDS 8.0' `
        -Detail 'ForceStrict = 1 (TLS wraps the TDS handshake).' `
        -Why 'Info because TDS 8.0 Strict is the stronger modern protocol posture on SQL Server 2022/2025.' `
        -Recommendation 'Keep Strict mode where all clients support TDS 8.0; validate tool/driver support on 2025.' `
        -FurtherReading $Doc.ForceEncrypt -EvidenceSection 'Force Encryption'
}
elseif ($null -ne $forceStrict) {
    Add-Finding -Severity Info -Category 'TLS / Endpoints' -Item 'Force Strict (TDS 8.0) not enabled' `
        -CheckId 'TLS-03' -CisRefs 'CIS §7 / TDS 8.0' `
        -Detail 'ForceStrict = 0.' `
        -Why 'Info because Strict/TDS 8.0 is recommended to evaluate on 2022/2025 when clients are ready.' `
        -Recommendation 'Plan TDS 8.0 Strict after confirming driver/tooling support.' `
        -FurtherReading $Doc.ForceEncrypt -EvidenceSection 'Force Encryption'
}

$hideInstance = Get-FirstObject -Items @(
    $forceRows | Where-Object { [string](Get-ObjectPropertyValue -Object $_ -Name 'ValueName') -eq 'HideInstance' }
)
if ($null -ne $hideInstance -and -not (Test-FlagOn (Get-ObjectPropertyValue -Object $hideInstance -Name 'ValueData'))) {
    Add-Finding -Severity Info -Category 'Network' -Item 'Instance not hidden' `
        -CheckId 'NET-06' -CisRefs 'CIS §2' `
        -Detail 'HideInstance = 0.' `
        -Why 'Info because hiding the instance reduces Browser/enumeration noise in production; not a substitute for firewalling.' `
        -Recommendation 'Hide production instances when Browser-based discovery is not required.' `
        -FurtherReading $Doc.ForceEncrypt -EvidenceSection 'Force Encryption'
}

$tlsCert = Get-FirstObject -Items @(
    $forceRows | Where-Object { [string](Get-ObjectPropertyValue -Object $_ -Name 'ValueName') -eq 'Certificate' }
)
if ($null -ne $tlsCert -and -not (Test-HasValue (Get-ObjectPropertyValue -Object $tlsCert -Name 'ValueData'))) {
    Add-Finding -Severity Warning -Category 'TLS / Endpoints' -Item 'No TLS certificate thumbprint configured' `
        -CheckId 'TLS-04' -CisRefs 'CIS §7' `
        -Detail 'SuperSocketNetLib Certificate value is empty.' `
        -Why 'Warning because Force Encryption without a configured certificate often falls back to incomplete or self-signed setups.' `
        -Recommendation 'Bind a CA-issued certificate with correct SAN in SQL Server network configuration.' `
        -FurtherReading $Doc.ForceEncrypt -EvidenceSection 'Force Encryption'
}

# --- Backup operator separation / NUL device / Azure URL cues ---
$nulBackups = @($Sections['Backup Encryption'] | Where-Object { Test-FlagOn $_.IsNulDevice })
if ($nulBackups.Count -gt 0) {
    $nulNames = @(Join-Affected ($nulBackups | ForEach-Object {
                "{0} ({1})" -f $_.DatabaseName, $_.BackupFinishDate
            }))
    Add-Finding -Severity Warning -Category 'Backup / Recovery' -Item 'Backup to NUL device' `
        -CheckId 'BK-03' -CisRefs 'ransomware resilience' `
        -Detail ("{0} recent backup(s) target NUL/NULL devices." -f $nulBackups.Count) `
        -Why 'Warning because NUL backups create a false sense of recovery readiness and are a known anti-forensic/ransomware-adjacent pattern.' `
        -Recommendation 'Remove NUL backup jobs; ensure real encrypted backups land on protected media.' `
        -FurtherReading $Doc.BackupEncrypt -EvidenceSection 'Backup Encryption' `
        -AffectedObjects $nulNames
}

$azureUrlBackups = @($Sections['Backup Encryption'] | Where-Object { Test-FlagOn $_.IsAzureBlobUrl })
if ($azureUrlBackups.Count -gt 0) {
    $azNames = @(Join-Affected ($azureUrlBackups | ForEach-Object { [string]$_.PhysicalDeviceName }))
    Add-Finding -Severity Info -Category 'Backup / Recovery' -Item 'Azure Blob URL backups present' `
        -CheckId 'BK-04' -CisRefs 'SQL 2025 immutable backup patterns' `
        -Detail ("{0} backup(s) appear to target Azure Blob/DFS URLs." -f $azureUrlBackups.Count) `
        -Why 'Info because cloud URL backups should use managed identity and immutable/WORM storage; T-SQL cannot prove immutability alone.' `
        -Recommendation 'Enable immutable storage / object lock; use MI for BACKUP TO URL; run retention-denial and clean-room restore drills.' `
        -FurtherReading $Doc.BackupEncrypt -EvidenceSection 'Backup Encryption' `
        -AffectedObjects $azNames
}

$sysadminBackupActors = @($Sections['Backup Operators'] | Where-Object {
        $_.SourceType -eq 'RecentBackupActor' -and (Test-FlagOn $_.IsSysadmin)
    })
if ($sysadminBackupActors.Count -gt 0) {
    $actorNames = @(Join-Affected ($sysadminBackupActors | ForEach-Object {
                "{0} @ {1}" -f $_.PrincipalName, $_.DatabaseName
            }))
    Add-Finding -Severity Warning -Category 'Backup / Recovery' -Item 'sysadmin performing recent backups' `
        -CheckId 'BK-05' -CisRefs 'ransomware resilience / separation of duties' `
        -Detail ("{0} recent backup actor row(s) map to sysadmin principals." -f $sysadminBackupActors.Count) `
        -Why 'Warning because ransomware resilience expects backup admins separated from day-to-day prod sysadmin identities.' `
        -Recommendation 'Use a dedicated backup identity (not standing prod sysadmin); protect keys and backup targets independently.' `
        -FurtherReading $Doc.BackupEncrypt -EvidenceSection 'Backup Operators' `
        -AffectedObjects $actorNames
}

$dbBackupOps = @($Sections['Database Role Members'] | Where-Object {
        $_.RoleName -eq 'db_backupoperator' -and $_.MemberName -notin @('dbo')
    })
$sysadminDbBackupOps = @($dbBackupOps | Where-Object {
        $member = [string]$_.MemberName
        @($Sections['Logins'] | Where-Object { [string]$_.LoginName -eq $member -and (Test-FlagOn $_.IsSysadmin) }).Count -gt 0
    })
if ($sysadminDbBackupOps.Count -gt 0) {
    $dboBackupNames = @(Join-Affected ($sysadminDbBackupOps | ForEach-Object {
                "{0} @ {1}" -f $_.MemberName, $_.DatabaseName
            }))
    Add-Finding -Severity Info -Category 'Backup / Recovery' -Item 'sysadmin also in db_backupoperator' `
        -CheckId 'BK-06' -CisRefs 'separation of duties' `
        -Detail ("{0} db_backupoperator member(s) are also sysadmin." -f $sysadminDbBackupOps.Count) `
        -Why 'Info because overlapping backup and sysadmin roles weaken separation-of-duties for recovery controls.' `
        -Recommendation 'Prefer dedicated backup operators without standing sysadmin.' `
        -FurtherReading $Doc.BackupEncrypt -EvidenceSection 'Database Role Members' `
        -AffectedObjects $dboBackupNames
}

# --- Process-control checklist (not fully auto-provable from T-SQL) ---
$processChecks = @(
    @{
        CheckId = 'PROC-01'; CisRefs = 'Research identity / PAM'
        Item    = 'MFA for privileged SQL admin access'
        Detail  = 'Phishing-resistant MFA via IdP/PAM cannot be proven from SQL catalog alone.'
        Rec     = 'Enforce MFA on Windows/Entra admin paths; eliminate shared DBA/sa usage.'
    }
    @{
        CheckId = 'PROC-02'; CisRefs = 'Research identity / JIT'
        Item    = 'JIT / time-boxed vendor access'
        Detail  = 'Just-in-time elevation and time-boxed vendor access are process/IdP controls.'
        Rec     = 'Issue named, time-boxed access through PAM; revoke standing vendor sysadmin.'
    }
    @{
        CheckId = 'PROC-03'; CisRefs = 'Research network'
        Item    = 'No public 1433/1434 reachability'
        Detail  = 'Listener inventory is collected, but public internet reachability requires firewall/NSG/external probe validation.'
        Rec     = 'Deny public 1433/1434; segment app→DB; prove with external reachability tests.'
    }
    @{
        CheckId = 'PROC-04'; CisRefs = 'ransomware resilience'
        Item    = 'Immutable / WORM backup retention'
        Detail  = 'URL/Azure backup targets may be present, but immutability/object-lock is not visible from msdb alone.'
        Rec     = 'Enable immutable storage; run a retention-denial test with a separate backup admin identity.'
    }
    @{
        CheckId = 'PROC-05'; CisRefs = 'ransomware resilience'
        Item    = 'Clean-room restore + CHECKDB drill'
        Detail  = 'Replicas/AGs are not DR by themselves; restore proof must be evidenced operationally.'
        Rec     = 'Schedule clean-room restore, CHECKDB, and business reconciliation drills; keep evidence.'
    }
    @{
        CheckId = 'PROC-06'; CisRefs = 'CIS §5 / monitoring'
        Item    = 'Off-host audit forwarder heartbeat'
        Detail  = 'SQL Audit objects can be inventoried, but off-host shipping and forwarder health need SIEM/ops proof.'
        Rec     = 'Ship audits off-host; alert on forwarder heartbeat gaps and high-signal events (grants, export spikes, retention changes).'
    }
    @{
        CheckId = 'PROC-07'; CisRefs = 'CIS §1 / Arc'
        Item    = 'Patch currency beyond engine CU string'
        Detail  = 'Product version is inventoried; drivers, backup agents, admin tools, and Arc auto-patching need estate process checks.'
        Rec     = 'Track CU/GDR plus agent/driver currency; use Arc automated patching where in scope.'
    }
    @{
        CheckId = 'PROC-08'; CisRefs = 'SQL 2025 AI policy'
        Item    = 'No prod PII to consumer AI'
        Detail  = 'AI/REST surface can be gated in-engine; data-classification policy for prompts remains organizational.'
        Rec     = 'Policy: no prod PII/secrets in consumer AI; use masked/synthetic data for AI-assisted dev; human approval for bulk export/grants.'
    }
)
$Sections['Process Controls'] = @(
    $processChecks | ForEach-Object {
        [PSCustomObject]@{
            CheckId         = $_.CheckId
            Control         = $_.Item
            CisRefs         = $_.CisRefs
            Status          = 'ManualValidationRequired'
            ValidationHint  = $_.Detail
            Recommendation  = $_.Rec
        }
    }
)
foreach ($pc in $processChecks) {
    Add-Finding -Severity Info -Category 'Process Controls' -Item $pc.Item `
        -CheckId $pc.CheckId -CisRefs $pc.CisRefs `
        -Detail $pc.Detail `
        -Why 'Info because this control is part of the research/CIS operational stack but cannot be fully auto-scored from T-SQL evidence.' `
        -Recommendation $pc.Rec `
        -EvidenceSection 'Process Controls'
}

# --- CIS baseline Pass/Fail/Warn/NA ---
function Set-CisFromEvidence {
    param(
        [string]$CheckId,
        [string]$Title,
        [string]$CisRefs,
        [string]$EvidenceSection,
        [ValidateSet('Pass', 'Fail', 'Warn', 'NA')]$Status,
        [string]$Detail
    )
    Add-CisResult -CheckId $CheckId -Title $Title -CisRefs $CisRefs `
        -Status $Status -Detail $Detail -EvidenceSection $EvidenceSection
}

function Get-CisStatusFromFindings {
    param([Parameter(Mandatory)][string]$CheckId)
    $hits = @($CriticalIssues + $WarningIssues + $InformationItems | Where-Object { [string]$_.CheckId -eq $CheckId })
    if ($hits.Count -eq 0) { return $null }
    if (@($hits | Where-Object { $_.Severity -eq 'Critical' }).Count -gt 0) { return 'Fail' }
    if (@($hits | Where-Object { $_.Severity -eq 'Warning' }).Count -gt 0) { return 'Fail' }
    # Info-only findings are confirmatory inventory / positive posture notes.
    return 'Pass'
}

# Surface-area style: Pass when config present and disabled (or enabled for default trace)
$saExpectations = @(
    @{ CheckId = 'SA-01'; Title = 'xp_cmdshell disabled'; Name = 'xp_cmdshell'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'SA-02'; Title = 'OLE Automation disabled'; Name = 'Ole Automation Procedures'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'SA-03'; Title = 'Ad Hoc Distributed Queries disabled'; Name = 'Ad Hoc Distributed Queries'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'SA-04'; Title = 'CLR disabled (or justified)'; Name = 'clr enabled'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'SA-06'; Title = 'Cross DB ownership chaining disabled'; Name = 'cross db ownership chaining'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'SA-07'; Title = 'Remote access disabled'; Name = 'remote access'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'SA-09'; Title = 'External scripts disabled'; Name = 'external scripts enabled'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'SA-10'; Title = 'Scan for startup procs disabled'; Name = 'scan for startup procs'; Cis = 'CIS §2'; WantOff = $true }
    @{ CheckId = 'AUD-01'; Title = 'Default trace enabled'; Name = 'default trace enabled'; Cis = 'CIS §5'; WantOff = $false }
    @{ CheckId = 'AI-01'; Title = 'External REST endpoint disabled'; Name = 'external rest endpoint enabled'; Cis = 'CIS 2025 §2/§3.15'; WantOff = $true }
    @{ CheckId = 'AI-02'; Title = 'External AI runtimes disabled'; Name = 'external AI runtimes enabled'; Cis = 'CIS 2025 AI'; WantOff = $true }
)
foreach ($exp in $saExpectations) {
    $val = Get-SurfaceConfigValue -Name $exp.Name
    if ($null -eq $val) {
        Set-CisFromEvidence -CheckId $exp.CheckId -Title $exp.Title -CisRefs $exp.Cis `
            -EvidenceSection 'Surface Area' -Status 'NA' `
            -Detail ("Configuration '{0}' not returned (version/edition may not expose it)." -f $exp.Name)
        continue
    }
    $isOn = Test-FlagOn $val
    $pass = if ($exp.WantOff) { -not $isOn } else { $isOn }
    Set-CisFromEvidence -CheckId $exp.CheckId -Title $exp.Title -CisRefs $exp.Cis `
        -EvidenceSection 'Surface Area' -Status $(if ($pass) { 'Pass' } else { 'Fail' }) `
        -Detail ("{0} value_in_use={1}" -f $exp.Name, $val)
}

# clr strict: Pass if CLR off OR strict on
$clrOn = Get-SurfaceConfigValue -Name 'clr enabled'
$clrStrict = Get-SurfaceConfigValue -Name 'clr strict security'
if ($null -eq $clrStrict) {
    Set-CisFromEvidence -CheckId 'SA-05' -Title 'CLR strict security enabled when CLR used' -CisRefs 'CIS §2' `
        -EvidenceSection 'Surface Area' -Status 'NA' -Detail 'clr strict security not returned.'
}
elseif (-not (Test-FlagOn $clrOn) -or (Test-FlagOn $clrStrict)) {
    Set-CisFromEvidence -CheckId 'SA-05' -Title 'CLR strict security enabled when CLR used' -CisRefs 'CIS §2' `
        -EvidenceSection 'Surface Area' -Status 'Pass' -Detail ("clr enabled={0}; clr strict security={1}" -f $clrOn, $clrStrict)
}
else {
    Set-CisFromEvidence -CheckId 'SA-05' -Title 'CLR strict security enabled when CLR used' -CisRefs 'CIS §2' `
        -EvidenceSection 'Surface Area' -Status 'Fail' -Detail 'CLR enabled with clr strict security off.'
}

# Force Encryption / TLS certificate from registry evidence (prefer NA over false Pass)
if ($null -eq $forceEnc) {
    Set-CisFromEvidence -CheckId 'TLS-02' -Title 'Force Encryption enabled' -CisRefs 'CIS §7' `
        -EvidenceSection 'Force Encryption' -Status 'NA' `
        -Detail 'ForceEncryption registry value not available to the assessment login/host.'
}
elseif (Test-FlagOn $forceEnc.ValueData) {
    Set-CisFromEvidence -CheckId 'TLS-02' -Title 'Force Encryption enabled' -CisRefs 'CIS §7' `
        -EvidenceSection 'Force Encryption' -Status 'Pass' -Detail 'ForceEncryption = 1'
}
else {
    Set-CisFromEvidence -CheckId 'TLS-02' -Title 'Force Encryption enabled' -CisRefs 'CIS §7' `
        -EvidenceSection 'Force Encryption' -Status 'Fail' -Detail 'ForceEncryption = 0'
}

if ($null -eq $tlsCert) {
    Set-CisFromEvidence -CheckId 'TLS-04' -Title 'TLS certificate configured' -CisRefs 'CIS §7' `
        -EvidenceSection 'Force Encryption' -Status 'NA' `
        -Detail 'Certificate registry value not returned.'
}
elseif (Test-HasValue $tlsCert.ValueData) {
    Set-CisFromEvidence -CheckId 'TLS-04' -Title 'TLS certificate configured' -CisRefs 'CIS §7' `
        -EvidenceSection 'Force Encryption' -Status 'Pass' -Detail 'Certificate thumbprint/value present.'
}
else {
    Set-CisFromEvidence -CheckId 'TLS-04' -Title 'TLS certificate configured' -CisRefs 'CIS §7' `
        -EvidenceSection 'Force Encryption' -Status 'Fail' -Detail 'Certificate value empty.'
}

$loginAuditRows = @($Sections['Login Audit and Error Logs'])
if ($loginAuditRows.Count -eq 0) {
    Set-CisFromEvidence -CheckId 'AUD-04' -Title 'Login auditing captures failed and successful' -CisRefs 'CIS §5' `
        -EvidenceSection 'Login Audit and Error Logs' -Status 'NA' -Detail 'Login audit registry rows not returned.'
    Set-CisFromEvidence -CheckId 'AUD-05' -Title 'Error log retention >= 12' -CisRefs 'CIS §5' `
        -EvidenceSection 'Login Audit and Error Logs' -Status 'NA' -Detail 'NumErrorLogs registry rows not returned.'
}

if ($tcpListeners.Count -eq 0) {
    Set-CisFromEvidence -CheckId 'NET-03' -Title 'Avoid default 1433/1434 exposure' -CisRefs 'CIS §2' `
        -EvidenceSection 'TCP Listeners' -Status 'NA' -Detail 'Listener inventory unavailable; do not treat as Pass.'
    Set-CisFromEvidence -CheckId 'NET-04' -Title 'Avoid all-interfaces SQL binds' -CisRefs 'CIS §2' `
        -EvidenceSection 'TCP Listeners' -Status 'NA' -Detail 'Listener inventory unavailable; do not treat as Pass.'
}

if ($recentBackups.Count -eq 0) {
    # BK-01 finding already Warning; ensure CIS is Fail not false Pass
    $existingBk = @($CisResults | Where-Object { $_.CheckId -eq 'BK-01' })
    if ($existingBk.Count -eq 0) {
        Set-CisFromEvidence -CheckId 'BK-01' -Title 'Recent backups encrypted' -CisRefs 'CIS §7' `
            -EvidenceSection 'Backup Encryption' -Status 'Fail' `
            -Detail 'No recent backup history to prove encryption posture.'
    }
}

# Finding-driven CIS rows (auth, priv, audit, tls, backup, ai perms, etc.)
$findingDriven = @(
    @{ CheckId = 'AUTH-01'; Title = 'Prefer Windows/Entra authentication'; Cis = 'CIS §3'; Section = 'Instance Info'; PassIfNoFail = $true }
    @{ CheckId = 'AUTH-02'; Title = 'No BUILTIN Administrators SQL login'; Cis = 'CIS §3'; Section = 'Logins'; PassIfNoFail = $true }
    @{ CheckId = 'AUTH-03'; Title = 'sa login disabled'; Cis = 'CIS §2/§3'; Section = 'Logins'; PassIfNoFail = $true }
    @{ CheckId = 'PWD-01'; Title = 'SQL logins enforce CHECK_POLICY'; Cis = 'CIS §4'; Section = 'Logins'; PassIfNoFail = $true }
    @{ CheckId = 'PWD-02'; Title = 'SQL logins enforce CHECK_EXPIRATION'; Cis = 'CIS §4'; Section = 'Logins'; PassIfNoFail = $true }
    @{ CheckId = 'PRIV-01'; Title = 'sysadmin membership reviewed'; Cis = 'CIS §3'; Section = 'Server Role Membership'; PassIfNoFail = $false }
    @{ CheckId = 'PRIV-02'; Title = 'No unnecessary CONTROL SERVER'; Cis = 'CIS §3'; Section = 'Server Permissions'; PassIfNoFail = $true }
    @{ CheckId = 'PRIV-03'; Title = 'No standing SQL sysadmin logins'; Cis = 'CIS §3'; Section = 'Logins'; PassIfNoFail = $true }
    @{ CheckId = 'PRIV-04'; Title = 'Apps not in db_owner'; Cis = 'CIS §3'; Section = 'Database Role Members'; PassIfNoFail = $true }
    @{ CheckId = 'AC-01'; Title = 'No orphaned users'; Cis = 'CIS §3'; Section = 'Orphaned Users'; PassIfNoFail = $true }
    @{ CheckId = 'AC-02'; Title = 'guest CONNECT revoked in user DBs'; Cis = 'CIS §3'; Section = 'Database Principals'; PassIfNoFail = $true }
    @{ CheckId = 'AC-03'; Title = 'public role tightened'; Cis = 'CIS §3'; Section = 'Public Permissions'; PassIfNoFail = $true }
    @{ CheckId = 'DB-01'; Title = 'TRUSTWORTHY off'; Cis = 'CIS §2'; Section = 'Encryption and TDE'; PassIfNoFail = $true }
    @{ CheckId = 'AUD-02'; Title = 'SQL Server Audit configured'; Cis = 'CIS §5'; Section = 'Audit Configuration'; PassIfNoFail = $true }
    @{ CheckId = 'AUD-04'; Title = 'Login auditing captures failed and successful'; Cis = 'CIS §5'; Section = 'Login Audit and Error Logs'; PassIfNoFail = $true }
    @{ CheckId = 'AUD-05'; Title = 'Error log retention >= 12'; Cis = 'CIS §5'; Section = 'Login Audit and Error Logs'; PassIfNoFail = $true }
    @{ CheckId = 'TLS-CLIENT-01'; Title = 'Clients validate server certificate'; Cis = 'CIS §7'; Section = 'Instance Info'; PassIfNoFail = $true }
    @{ CheckId = 'NET-03'; Title = 'Avoid default 1433/1434 exposure'; Cis = 'CIS §2'; Section = 'TCP Listeners'; PassIfNoFail = ($tcpListeners.Count -gt 0) }
    @{ CheckId = 'NET-04'; Title = 'Avoid all-interfaces SQL binds'; Cis = 'CIS §2'; Section = 'TCP Listeners'; PassIfNoFail = ($tcpListeners.Count -gt 0) }
    @{ CheckId = 'BK-01'; Title = 'Recent backups encrypted'; Cis = 'CIS §7'; Section = 'Backup Encryption'; PassIfNoFail = ($recentBackups.Count -gt 0 -and $unencryptedBackups.Count -eq 0) }
    @{ CheckId = 'BK-03'; Title = 'No backups to NUL'; Cis = 'ransomware'; Section = 'Backup Encryption'; PassIfNoFail = $true }
    @{ CheckId = 'BK-05'; Title = 'Backup identity separated from sysadmin'; Cis = 'ransomware'; Section = 'Backup Operators'; PassIfNoFail = $true }
    @{ CheckId = 'AI-04'; Title = 'REST endpoint EXECUTE least privilege (CIS 3.15)'; Cis = 'CIS 2025 §3.15'; Section = 'AI REST Egress'; PassIfNoFail = $true }
    @{ CheckId = 'CERT-01'; Title = 'No expired certificates'; Cis = 'CIS §7'; Section = 'Certificates'; PassIfNoFail = $true }
)
foreach ($fd in $findingDriven) {
    $existing = @($CisResults | Where-Object { $_.CheckId -eq $fd.CheckId })
    if ($existing.Count -gt 0) { continue }
    $fromFindings = Get-CisStatusFromFindings -CheckId $fd.CheckId
    if ($null -eq $fromFindings) {
        $status = if ($fd.PassIfNoFail) { 'Pass' } else { 'Warn' }
        $detail = if ($fd.PassIfNoFail) { 'No failing finding raised for this check.' } else { 'Review evidence; membership/inventory warrants manual confirmation.' }
        Set-CisFromEvidence -CheckId $fd.CheckId -Title $fd.Title -CisRefs $fd.Cis `
            -EvidenceSection $fd.Section -Status $status -Detail $detail
    }
    else {
        Set-CisFromEvidence -CheckId $fd.CheckId -Title $fd.Title -CisRefs $fd.Cis `
            -EvidenceSection $fd.Section -Status $fromFindings `
            -Detail ("Derived from finding severity for {0}." -f $fd.CheckId)
    }
}

# Process controls => NA (manual)
foreach ($pc in $processChecks) {
    Set-CisFromEvidence -CheckId $pc.CheckId -Title $pc.Item -CisRefs $pc.CisRefs `
        -EvidenceSection 'Process Controls' -Status 'NA' -Detail $pc.Detail
}

$Sections['CIS Baseline'] = @($CisResults | Sort-Object CisRefs, CheckId)
$cisPass = @($CisResults | Where-Object { $_.Status -eq 'Pass' }).Count
$cisFail = @($CisResults | Where-Object { $_.Status -eq 'Fail' }).Count
$cisWarn = @($CisResults | Where-Object { $_.Status -eq 'Warn' }).Count
$cisNa = @($CisResults | Where-Object { $_.Status -eq 'NA' }).Count
$cisScored = $cisPass + $cisFail + $cisWarn
$cisPassRate = if ($cisScored -gt 0) { [Math]::Round(100.0 * $cisPass / $cisScored, 1) } else { 0 }

# Security score: blend finding severity with CIS pass rate
$score = 100
$score -= [Math]::Min(50, $CriticalIssues.Count * 12)
$score -= [Math]::Min(25, $WarningIssues.Count * 2)
$score -= [Math]::Min(10, $CollectionErrors.Count * 2)
if ($cisScored -gt 0) {
    $cisComponent = [Math]::Round($cisPassRate * 0.25)
    $score = [Math]::Min(100, [int]([Math]::Round(($score * 0.75) + $cisComponent)))
}
if ($score -lt 0) { $score = 0 }
$healthClass = if ($score -ge 85 -and $cisFail -eq 0) { 'good' } elseif ($score -ge 65) { 'warn' } else { 'bad' }
$healthLabel = switch ($healthClass) {
    'good' { 'Hardened / Acceptable' }
    'warn' { 'Needs Attention' }
    default { 'High Risk' }
}

$allFindings = @($CriticalIssues + $WarningIssues + $InformationItems)
$categoryGroups = @($allFindings | Where-Object { $_.Severity -in @('Critical', 'Warning') } |
        Group-Object Category | Sort-Object Count -Descending |
        ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Count = $_.Count } })

Write-Host ("Findings: Critical={0} Warning={1} Info={2} | Score={3} | CIS Pass={4}% (P{5}/F{6}/W{7}/NA{8})" -f `
        $CriticalIssues.Count, $WarningIssues.Count, $InformationItems.Count, $score, $cisPassRate, $cisPass, $cisFail, $cisWarn, $cisNa) -ForegroundColor Cyan
Write-AssessmentLog -Severity INFO -Section 'Analysis' -Message ("Score={0}; Critical={1}; Warning={2}; Info={3}; CisPassRate={4}; CisFail={5}" -f `
        $score, $CriticalIssues.Count, $WarningIssues.Count, $InformationItems.Count, $cisPassRate, $cisFail)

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
        $cisHtml = ''
        if ((Test-HasValue $f.CheckId) -or (Test-HasValue $f.CisRefs)) {
            $cisHtml = "<div class='finding-block'><div class='finding-label'>Check / CIS</div><p>$(ConvertTo-HtmlEncoded (("[{0}] {1}" -f $f.CheckId, $f.CisRefs).Trim()))</p></div>"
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
  $cisHtml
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
        <div class='meta'>Auth: $(ConvertTo-HtmlEncoded $authModeLabel) | Database scope: $(ConvertTo-HtmlEncoded $DatabaseScopeLabel) | Cert severity env: $(ConvertTo-HtmlEncoded $EnvContext.Label) ($envSwitchLabel)</div>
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
      <div class='score'>
        <div class='score-value'>$cisPassRate%</div>
        <div class='score-label'>CIS Pass Rate</div>
        <div class='score-status'>P$cisPass / F$cisFail / W$cisWarn / NA$cisNa</div>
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
      <div><strong>Info</strong> — inventory, process-control checklist, or confirm-expected posture.</div>
      <div><strong>CIS</strong> — Pass/Fail/Warn from automated evidence; NA = manual/process control (MFA, immutable backup proof, public reachability, etc.).</div>
    </div>
    <div class='note'>Click a KPI to filter findings on this page. Use <em>Open evidence</em> on a finding to drill into the detailed collector section. Review the CIS Baseline section for Pass/Fail coverage. Use Export to PDF (browser print dialog → Save as PDF).</div>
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
        @{ Name = 'CIS Baseline'; Group = 'Compliance' },
        @{ Name = 'Process Controls'; Group = 'Compliance' },
        @{ Name = 'Instance Info'; Group = 'Identity' },
        @{ Name = 'SQL Services'; Group = 'Identity' },
        @{ Name = 'Surface Area'; Group = 'Hardening' },
        @{ Name = 'Logins'; Group = 'Access' },
        @{ Name = 'Server Role Membership'; Group = 'Access' },
        @{ Name = 'Server Permissions'; Group = 'Access' },
        @{ Name = 'Database Principals'; Group = 'Access' },
        @{ Name = 'Database Role Members'; Group = 'Access' },
        @{ Name = 'Orphaned Users'; Group = 'Access' },
        @{ Name = 'Public Permissions'; Group = 'Access' },
        @{ Name = 'Encryption and TDE'; Group = 'Encryption' },
        @{ Name = 'Certificates'; Group = 'Encryption' },
        @{ Name = 'Always Encrypted'; Group = 'Encryption' },
        @{ Name = 'Data Protection'; Group = 'Encryption' },
        @{ Name = 'Force Encryption'; Group = 'Network' },
        @{ Name = 'TCP Listeners'; Group = 'Network' },
        @{ Name = 'Endpoints'; Group = 'Network' },
        @{ Name = 'Linked Servers'; Group = 'Network' },
        @{ Name = 'Audit Configuration'; Group = 'Auditing' },
        @{ Name = 'Login Audit and Error Logs'; Group = 'Auditing' },
        @{ Name = 'Backup Encryption'; Group = 'Backup' },
        @{ Name = 'Backup Operators'; Group = 'Backup' },
        @{ Name = 'AI REST Egress'; Group = 'AI / 2025' },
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
        [PSCustomObject]@{ Category = 'Compliance'; Section = 'CIS Baseline'; Sheet = 'CIS-Baseline' }
        [PSCustomObject]@{ Category = 'Compliance'; Section = 'Process Controls'; Sheet = 'CIS-Process' }
        [PSCustomObject]@{ Category = 'Identity'; Section = 'Instance Info'; Sheet = 'ID-Instance' }
        [PSCustomObject]@{ Category = 'Identity'; Section = 'SQL Services'; Sheet = 'ID-Services' }
        [PSCustomObject]@{ Category = 'Hardening'; Section = 'Surface Area'; Sheet = 'HD-Surface Area' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Logins'; Sheet = 'AC-Logins' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Server Role Membership'; Sheet = 'AC-Server Roles' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Server Permissions'; Sheet = 'AC-Server Perms' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Database Principals'; Sheet = 'AC-DB Principals' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Database Role Members'; Sheet = 'AC-DB Roles' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Orphaned Users'; Sheet = 'AC-Orphans' }
        [PSCustomObject]@{ Category = 'Access'; Section = 'Public Permissions'; Sheet = 'AC-Public Perms' }
        [PSCustomObject]@{ Category = 'Encryption'; Section = 'Encryption and TDE'; Sheet = 'EN-TDE' }
        [PSCustomObject]@{ Category = 'Encryption'; Section = 'Certificates'; Sheet = 'EN-Certificates' }
        [PSCustomObject]@{ Category = 'Encryption'; Section = 'Always Encrypted'; Sheet = 'EN-Always Encrypted' }
        [PSCustomObject]@{ Category = 'Encryption'; Section = 'Data Protection'; Sheet = 'EN-Data Protection' }
        [PSCustomObject]@{ Category = 'Network'; Section = 'Force Encryption'; Sheet = 'NW-Force Encrypt' }
        [PSCustomObject]@{ Category = 'Network'; Section = 'TCP Listeners'; Sheet = 'NW-TCP Listeners' }
        [PSCustomObject]@{ Category = 'Network'; Section = 'Endpoints'; Sheet = 'NW-Endpoints' }
        [PSCustomObject]@{ Category = 'Network'; Section = 'Linked Servers'; Sheet = 'NW-Linked Servers' }
        [PSCustomObject]@{ Category = 'Auditing'; Section = 'Audit Configuration'; Sheet = 'AU-Audit' }
        [PSCustomObject]@{ Category = 'Auditing'; Section = 'Login Audit and Error Logs'; Sheet = 'AU-Login ErrorLog' }
        [PSCustomObject]@{ Category = 'Backup'; Section = 'Backup Encryption'; Sheet = 'BK-Encryption' }
        [PSCustomObject]@{ Category = 'Backup'; Section = 'Backup Operators'; Sheet = 'BK-Operators' }
        [PSCustomObject]@{ Category = 'AI / 2025'; Section = 'AI REST Egress'; Sheet = 'AI-REST Egress' }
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
            @('Cert severity env', "$($EnvContext.Label) ($envSwitchLabel)"),
            @('Security Score', "$score / 100"),
            @('Status', $healthLabel),
            @('CIS Pass Rate', "$cisPassRate%"),
            @('CIS Pass/Fail/Warn/NA', "P$cisPass / F$cisFail / W$cisWarn / NA$cisNa"),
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
        if ($cisFail -gt 0) { Set-ExcelRange -Worksheet $summarySheet -Range 'B9:B10' -Bold -FontColor $warningColor }
        if (@($CriticalIssues).Count -gt 0) { Set-ExcelRange -Worksheet $summarySheet -Range 'B11' -Bold -FontColor $criticalColor }
        if (@($WarningIssues).Count -gt 0) { Set-ExcelRange -Worksheet $summarySheet -Range 'B12' -Bold -FontColor $warningColor }
        $summarySheet.Column(1).Width = 22
        $summarySheet.Column(2).Width = 55

        $findingsTitleRow = $kpiEndRow + 2
        $summarySheet.Cells[$findingsTitleRow, 1].Value = 'All Findings (Critical, Warning, Info)'
        Set-ExcelRange -Worksheet $summarySheet -Range "A${findingsTitleRow}:E${findingsTitleRow}" -Merge -Bold `
            -FontSize 13 -FontColor $darkBlue -BackgroundColor $skyBlue
        $findingRows = @(ConvertTo-ExportObject -Data $allFindings |
                Select-Object Severity, CheckId, CisRefs, Category, Item, Detail, Why, AffectedObjects, Recommendation, FurtherReading, EvidenceSection)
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
