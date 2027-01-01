<#
.SYNOPSIS
Creates an app management policy that refuses secrets valid for more than 180 days, for the lab apps only.

.DESCRIPTION
The tenant-wide default policy isn't touched, so no other app is affected. Run it as a Global Administrator.
-Remove deletes the policy again.

.EXAMPLE
.\Set-SecretPolicy.ps1 -TenantId contoso.onmicrosoft.com -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$graph = 'https://graph.microsoft.com/v1.0'
$policyName = 'gov-lab-secret-lifetime'
$days = (Get-Content (Join-Path $PSScriptRoot '../config/rules.json') -Raw | ConvertFrom-Json).secretMaxLifetimeDays
$names = 'gov-lab-healthy', 'gov-lab-long-secret', 'gov-lab-no-owner', 'gov-lab-broad-access', 'gov-lab-hidden-secret', 'gov-lab-not-mine'

function Invoke-Graph([string]$Method, [string]$Path, $Body) {
    $options = @{ Method = $Method; Uri = "$graph/$Path"; OutputType = 'PSObject' }
    if ($Body) { $options.Body = $Body | ConvertTo-Json -Depth 6; $options.ContentType = 'application/json' }
    Invoke-MgGraphRequest @options
}

Connect-MgGraph -TenantId $TenantId -NoWelcome -ContextScope Process -Scopes 'Application.ReadWrite.All', 'Policy.Read.All', 'Policy.ReadWrite.ApplicationConfiguration'
$policy = @((Invoke-Graph GET 'policies/appManagementPolicies').value | Where-Object { $_.displayName -eq $policyName })[0]

if ($Remove) {
    if ($policy -and $PSCmdlet.ShouldProcess($policyName, 'Delete policy')) {
        Invoke-Graph DELETE "policies/appManagementPolicies/$($policy.id)" | Out-Null
        Write-Output "$policyName deleted"
    }
    return
}

if (-not $policy) {
    if ($PSCmdlet.ShouldProcess($policyName, "Create policy, secrets valid for at most $days days")) {
        $policy = Invoke-Graph POST 'policies/appManagementPolicies' @{
            displayName  = $policyName
            description  = 'Lab apps for entra-app-governance'
            isEnabled    = $true
            restrictions = @{
                passwordCredentials = @(@{
                        restrictionType                     = 'passwordLifetime'
                        state                               = 'enabled'
                        maxLifetime                         = "P${days}D"
                        restrictForAppsCreatedAfterDateTime = '2020-01-01T00:00:00Z'
                    })
            }
        }
        Write-Output "$policyName created"
    }
}

foreach ($name in $names) {
    foreach ($type in 'applications', 'servicePrincipals') {
        foreach ($object in @((Invoke-Graph GET "${type}?`$filter=displayName eq '$name'&`$select=id").value | Where-Object { $_ })) {
            $current = @((Invoke-Graph GET "$type/$($object.id)/appManagementPolicies").value | Where-Object { $_ })
            if ($current.Count) { Write-Output "$name ($type) already has a policy, skipped"; continue }
            if ($PSCmdlet.ShouldProcess("$name ($type)", "Assign $policyName")) {
                Invoke-Graph POST "$type/$($object.id)/appManagementPolicies/`$ref" @{ '@odata.id' = "$graph/policies/appManagementPolicies/$($policy.id)" } | Out-Null
                Write-Output "$name ($type) covered"
            }
        }
    }
}
