<#
.SYNOPSIS
Plans and applies fixes for the lab apps. Used by the Fix workflow.

.DESCRIPTION
Plan uses the read-only scan identity. Apply uses the fix identity, which can only change apps it owns,
and runs after approval.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Plan', 'Apply')][string]$Stage,
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$ClientId,
    [switch]$Undo,
    [string]$PlanJson,
    [Parameter(Mandatory)][string]$SummaryPath
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'src/AppGovernance/AppGovernance.psd1') -Force

$config = @{}
foreach ($name in 'rules', 'permissions', 'exceptions') {
    $config[$name] = Get-Content (Join-Path $PSScriptRoot "config/$name.json") -Raw | ConvertFrom-Json | ForEach-Object { $_ }
}
$exceptions = @($config.exceptions | Where-Object { $_ })
$problems = @(Test-ExceptionList -Exceptions $exceptions -Rules $config.rules)
if ($problems.Count) { throw ($problems -join "`n") }

$token = Get-GitHubGraphToken -TenantId $TenantId -ClientId $ClientId
Write-Output "::add-mask::$token"
$headers = @{ Authorization = "Bearer $token" }

if ($Stage -eq 'Plan') {
    $request = { param($url) Invoke-RestMethod -Uri $url -Headers $headers }.GetNewClosure()
    $snapshot = Get-TenantSnapshot -TenantId $TenantId -Request $request
    $findings = @(Find-AppRisk -Snapshot $snapshot -Rules $config.rules -Permissions $config.permissions -Exceptions $exceptions)
    $plan = @(New-FixPlan -Snapshot $snapshot -Findings $findings -Rules $config.rules -Undo:$Undo)

    $lines = @('### Plan', '')
    if ($plan.Count) {
        $lines += '| App | Action | Because of |', '| --- | --- | --- |'
        $lines += foreach ($step in $plan) { "| ``$($step.Name -replace '[^\w.\-]', '')`` | $($step.Action) | $($step.Rule) |" }
        if (@($plan | Where-Object { $_.Action -eq 'remove-secret' }).Count) { $lines += '', 'A removed secret cannot be restored. A disabled app can be turned back on.' }
    }
    else { $lines += 'Nothing to do.' }

    "count=$($plan.Count)" | Add-Content $env:GITHUB_OUTPUT
    "plan=$(ConvertTo-Json $plan -Compress)" | Add-Content $env:GITHUB_OUTPUT
}
else {
    $request = {
        param($method, $url, $body)
        $options = @{ Method = $method; Uri = $url; Headers = $headers }
        if ($body) { $options.Body = $body | ConvertTo-Json; $options.ContentType = 'application/json' }
        Invoke-RestMethod @options
    }.GetNewClosure()
    $plan = @($PlanJson | ConvertFrom-Json | ForEach-Object { $_ })
    $results = @(Invoke-FixPlan -Plan $plan -Rules $config.rules -Request $request)

    $lines = @("### Result, $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC", '', '| App | Action | Before | After | Status |', '| --- | --- | --- | --- | --- |')
    $lines += foreach ($result in $results) {
        "| ``$($result.Name -replace '[^\w.\-]', '')`` | $($result.Action) | $($result.Before) | $($result.After) | $($result.Status) |"
    }
}

$lines | Set-Content $SummaryPath -Encoding utf8
$lines | Add-Content $env:GITHUB_STEP_SUMMARY -Encoding utf8

if ($Stage -eq 'Apply' -and @($results | Where-Object { $_.Status -notin 'done', 'already done' }).Count) { exit 1 }
