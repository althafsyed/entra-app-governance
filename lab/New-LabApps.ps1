<#
.SYNOPSIS
Creates the lab apps, each with one known problem. Run it as a Global Administrator.

.DESCRIPTION
No app gets a permission that can change the tenant. The fix identity becomes an owner of every app
except gov-lab-not-mine, which proves that it can't change anything else.
Secrets aren't shown. One is kept, encrypted for your Windows account, for Test-LabAppSignIn.ps1.

.EXAMPLE
.\New-LabApps.ps1 -TenantId contoso.onmicrosoft.com -FixClientId 00000000-0000-0000-0000-000000000000 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '', Justification = 'Graph returns it as plain text, this encrypts it')]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][guid]$FixClientId,
    [string]$SecretPath = (Join-Path $HOME 'gov-lab-broad-access.xml')
)

$ErrorActionPreference = 'Stop'
$graph = 'https://graph.microsoft.com/v1.0'

$apps = @(
    @{ Name = 'gov-lab-healthy'; SecretDays = 90 }
    @{ Name = 'gov-lab-long-secret'; SecretDays = 730 }
    @{ Name = 'gov-lab-no-owner'; NoOwner = $true }
    @{ Name = 'gov-lab-broad-access'; SecretDays = 90; Permission = 'Directory.Read.All'; KeepSecret = $true }
    @{ Name = 'gov-lab-hidden-secret'; HiddenSecretDays = 90 }
    @{ Name = 'gov-lab-not-mine'; SecretDays = 730; NotMine = $true }
)

function Invoke-Graph([string]$Method, [string]$Path, $Body) {
    $options = @{ Method = $Method; Uri = "$graph/$Path"; OutputType = 'PSObject' }
    if ($Body) { $options.Body = $Body | ConvertTo-Json -Depth 5; $options.ContentType = 'application/json' }

    # a new object can take a few seconds to exist everywhere
    for ($attempt = 1; ; $attempt++) {
        try { return Invoke-MgGraphRequest @options }
        catch {
            if ($attempt -ge 6 -or "$_" -notmatch 'NotFound|does not exist|not found|does not reference a valid|Not a valid reference') { throw }
            Start-Sleep -Seconds 5
        }
    }
}

function Add-Secret([string]$Path, [int]$Days) {
    Invoke-Graph POST "$Path/addPassword" @{
        passwordCredential = @{ displayName = 'lab'; endDateTime = [datetime]::UtcNow.AddDays($Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    }
}

function Add-Owner([string]$Path, [string]$Id) {
    $current = @((Invoke-Graph GET "$Path/owners?`$select=id").value | ForEach-Object { $_.id })
    if ($Id -notin $current) { Invoke-Graph POST "$Path/owners/`$ref" @{ '@odata.id' = "$graph/directoryObjects/$Id" } | Out-Null }
}

Connect-MgGraph -TenantId $TenantId -NoWelcome -ContextScope Process -Scopes 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'User.Read'
$me = (Invoke-Graph GET 'me?$select=id').id
$fix = (Invoke-Graph GET "servicePrincipals(appId='$FixClientId')?`$select=id,displayName")
if ($fix.displayName -ne 'appgov-github-fix') { throw "FixClientId belongs to '$($fix.displayName)', expected appgov-github-fix." }

foreach ($lab in $apps) {
    $name = $lab.Name
    if (@((Invoke-Graph GET "applications?`$filter=displayName eq '$name'&`$select=id").value).Count) {
        Write-Output "$name already exists, skipped"
        continue
    }
    if (-not $PSCmdlet.ShouldProcess($name, 'Create lab app')) { continue }

    $app = Invoke-Graph POST 'applications' @{ displayName = $name; signInAudience = 'AzureADMyOrg'; description = 'Lab app for entra-app-governance. Safe to delete.' }
    try {
        $principal = Invoke-Graph POST 'servicePrincipals' @{ appId = $app.appId }
        $appPath = "applications/$($app.id)"
        $principalPath = "servicePrincipals/$($principal.id)"

        if (-not $lab.NotMine) {
            Add-Owner $appPath $fix.id
            Add-Owner $principalPath $fix.id
        }
        if ($lab.NoOwner) {
            # Entra can add the creator as an owner
            foreach ($owner in @((Invoke-Graph GET "$appPath/owners?`$select=id").value | Where-Object { $_.id -eq $me })) {
                Invoke-Graph DELETE "$appPath/owners/$($owner.id)/`$ref" | Out-Null
            }
        }
        else { Add-Owner $appPath $me }

        if ($lab.SecretDays) {
            $secret = Add-Secret $appPath $lab.SecretDays
            if ($lab.KeepSecret) {
                [pscustomobject]@{
                    TenantId = (Get-MgContext).TenantId
                    ClientId = $app.appId
                    Secret   = ConvertTo-SecureString $secret.secretText -AsPlainText -Force
                } | Export-Clixml $SecretPath
            }
            $secret = $null
        }
        if ($lab.HiddenSecretDays) { Add-Secret $principalPath $lab.HiddenSecretDays | Out-Null }

        if ($lab.Permission) {
            $api = Invoke-Graph GET "servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?`$select=id,appRoles"
            $role = @($api.appRoles | Where-Object { $_.value -eq $lab.Permission })[0]
            Invoke-Graph POST "$principalPath/appRoleAssignments" @{ principalId = $principal.id; resourceId = $api.id; appRoleId = $role.id } | Out-Null
        }
    }
    catch {
        # a half-made app would be skipped next time
        Invoke-Graph DELETE "applications/$($app.id)" | Out-Null
        throw
    }
    Write-Output "$name created"
}
