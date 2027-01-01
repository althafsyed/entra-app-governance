<#
.SYNOPSIS
Tries to sign in as gov-lab-broad-access. Run it before the fix, after it, and after the undo.
#>
[CmdletBinding()]
param([string]$SecretPath = (Join-Path $HOME 'gov-lab-broad-access.xml'))

$ErrorActionPreference = 'Stop'
$lab = Import-Clixml $SecretPath
$body = @{
    client_id     = $lab.ClientId
    client_secret = (New-Object System.Net.NetworkCredential('', $lab.Secret)).Password
    scope         = 'https://graph.microsoft.com/.default'
    grant_type    = 'client_credentials'
}

$time = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
try {
    $null = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$($lab.TenantId)/oauth2/v2.0/token" -Body $body
    Write-Output "$time  gov-lab-broad-access: sign-in WORKED"
}
catch {
    $code = if ("$($_.ErrorDetails) $_" -match 'AADSTS\d+') { $Matches[0] } else { 'no AADSTS code' }
    Write-Output "$time  gov-lab-broad-access: sign-in FAILED ($code)"
}
