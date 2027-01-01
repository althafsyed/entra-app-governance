<#
.SYNOPSIS
Tries to add a two-year secret and a 90-day secret to gov-lab-healthy, and removes what it added.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$TenantId)

$ErrorActionPreference = 'Stop'
$graph = 'https://graph.microsoft.com/v1.0'
Connect-MgGraph -TenantId $TenantId -NoWelcome -ContextScope Process -Scopes 'Application.ReadWrite.All'

$found = @((Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "$graph/applications?`$filter=displayName eq 'gov-lab-healthy'&`$select=id").value)
if ($found.Count -ne 1) { throw "Expected one gov-lab-healthy app, found $($found.Count)." }

foreach ($days in 730, 90) {
    $time = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $body = @{ passwordCredential = @{ displayName = 'policy-test'; endDateTime = [datetime]::UtcNow.AddDays($days).ToString('yyyy-MM-ddTHH:mm:ssZ') } } | ConvertTo-Json
    $secret = $null
    try {
        $secret = Invoke-MgGraphRequest -Method POST -OutputType PSObject -Uri "$graph/applications/$($found[0].id)/addPassword" -Body $body -ContentType 'application/json'
        Write-Output "$time  $days-day secret: ADDED"
    }
    catch {
        # show the reason, a refusal by the policy and a typo look the same otherwise
        $details = "$($_.ErrorDetails) $_"
        $reason = if ($details -match '"message"\s*:\s*"([^"]+)"') { $Matches[1] } else { $_.Exception.Message }
        Write-Output "$time  $days-day secret: REFUSED - $reason"
    }
    if ($secret) {
        Start-Sleep -Seconds 5
        Invoke-MgGraphRequest -Method POST -Uri "$graph/applications/$($found[0].id)/removePassword" -Body (@{ keyId = $secret.keyId } | ConvertTo-Json) -ContentType 'application/json' | Out-Null
        Write-Output '                     removed again'
    }
}
