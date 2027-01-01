<#
.SYNOPSIS
Finds risky app registrations and service accounts. Read-only.

.DESCRIPTION
In GitHub Actions it signs in with OIDC and writes the public report.
On your own machine, use -Interactive. That also writes the full findings, with names, to a CSV
outside the repository.

.EXAMPLE
.\Invoke-AppScan.ps1 -Interactive -TenantId contoso.onmicrosoft.com
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [string]$ClientId,
    [switch]$Interactive,
    [string]$ReportPath,
    [string]$CsvPath = (Join-Path $HOME 'app-scan.csv')
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'src/AppGovernance/AppGovernance.psd1') -Force

$config = @{}
foreach ($name in 'rules', 'permissions', 'exceptions') {
    # 5.1 emits a JSON array as one object, the extra pipe unrolls it
    $config[$name] = Get-Content (Join-Path $PSScriptRoot "config/$name.json") -Raw | ConvertFrom-Json | ForEach-Object { $_ }
}
$exceptions = @($config.exceptions | Where-Object { $_ })

$problems = @(Test-ExceptionList -Exceptions $exceptions -Rules $config.rules)
if ($problems.Count) { throw ($problems -join "`n") }

if ($Interactive) {
    Connect-MgGraph -TenantId $TenantId -NoWelcome -ContextScope Process -Scopes @(
        'Application.Read.All', 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All'
    )
    $TenantId = (Get-MgContext).TenantId
    $request = { param($url) Invoke-MgGraphRequest -Method GET -Uri $url -OutputType PSObject }
}
else {
    if (-not $ClientId) { throw 'Use -ClientId in the pipeline or -Interactive on your machine.' }
    $token = Get-GitHubGraphToken -TenantId $TenantId -ClientId $ClientId
    Write-Output "::add-mask::$token"
    $headers = @{ Authorization = "Bearer $token" }
    $request = { param($url) Invoke-RestMethod -Uri $url -Headers $headers }.GetNewClosure()
}

$snapshot = Get-TenantSnapshot -TenantId $TenantId -Request $request
$findings = @(Find-AppRisk -Snapshot $snapshot -Rules $config.rules -Permissions $config.permissions -Exceptions $exceptions)
$report = ConvertTo-PublicReport -Snapshot $snapshot -Findings $findings -Rules $config.rules

if ($ReportPath) { $report | Set-Content -Path $ReportPath -Encoding utf8 }

if ($Interactive) {
    $findings | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8
    $findings | Group-Object Severity -NoElement | Format-Table Name, Count -AutoSize
    foreach ($item in $snapshot.NotChecked) { Write-Warning "Not checked: $item" }
    Write-Output "Full list: $CsvPath"
}
