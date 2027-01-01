<#
.SYNOPSIS
Deletes the lab apps. Only these exact names, and it asks for each one.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [string]$SecretPath = (Join-Path $HOME 'gov-lab-broad-access.xml')
)

$ErrorActionPreference = 'Stop'
$names = 'gov-lab-healthy', 'gov-lab-long-secret', 'gov-lab-no-owner', 'gov-lab-broad-access', 'gov-lab-hidden-secret', 'gov-lab-not-mine'

Connect-MgGraph -TenantId $TenantId -NoWelcome -ContextScope Process -Scopes 'Application.ReadWrite.All'
foreach ($name in $names) {
    $found = (Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "https://graph.microsoft.com/v1.0/applications?`$filter=displayName eq '$name'&`$select=id,appId").value
    foreach ($app in $found) {
        if ($PSCmdlet.ShouldProcess("$name ($($app.appId))", 'Delete')) {
            Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/applications/$($app.id)"
            Write-Output "$name deleted"
        }
    }
}
if ((Test-Path $SecretPath) -and $PSCmdlet.ShouldProcess($SecretPath, 'Delete')) { Remove-Item $SecretPath -Confirm:$false }
