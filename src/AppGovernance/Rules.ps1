$MicrosoftTenants = @(
    'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
    '72f988bf-86f1-41af-91ab-2d7cd011db47'
)

# exceptions for these must list what is accepted
$AccessRules = @('broad-access', 'directory-role')

$SeverityOrder = @{ critical = 0; high = 1; medium = 2; low = 3 }

function ConvertTo-UtcDate {
    # PowerShell 7 parses JSON dates, 5.1 leaves strings
    param($Value)
    if (-not $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    [DateTimeOffset]::Parse($Value, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}

function Get-PermissionSeverity {
    param([string]$Permission, $Permissions)
    foreach ($level in 'critical', 'high', 'medium') {
        foreach ($pattern in $Permissions.$level) {
            if ($Permission -like $pattern) { return $level }
        }
    }
    'low'
}

function Get-KeyFinding {
    # A secret or certificate gives at most one finding, the first that matches.
    param($Key, [string]$Type, $Rules, [datetime]$Now)

    $end = ConvertTo-UtcDate $Key.endDateTime
    $start = ConvertTo-UtcDate $Key.startDateTime
    $maxLifetime = if ($Type -eq 'secret') { $Rules.secretMaxLifetimeDays } else { $Rules.certificateMaxLifetimeDays }

    if ($end -and $end -lt $Now) {
        return @{ Rule = "expired-$Type"; Severity = 'low'; Detail = "Expired on $($end.ToString('yyyy-MM-dd')), safe to remove" }
    }
    if ($Type -eq 'secret' -and $start -and ($Now - $start).TotalDays -gt $Rules.secretMaxAgeDays) {
        $age = [int][math]::Floor(($Now - $start).TotalDays)
        return @{ Rule = 'old-secret'; Severity = 'high'; Detail = "In use for $age days, limit is $($Rules.secretMaxAgeDays)" }
    }
    if (-not $end -or -not $start -or ($end - $start).TotalDays -gt $maxLifetime) {
        $lifetime = if ($end -and $start) { "$([int][math]::Round(($end - $start).TotalDays)) days" } else { 'an unknown time' }
        return @{ Rule = "long-lived-$Type"; Severity = 'medium'; Detail = "Valid for $lifetime, limit is $maxLifetime" }
    }
    if (($end - $Now).TotalDays -le $Rules.expiryWarningDays) {
        return @{ Rule = "expiring-$Type"; Severity = 'low'; Detail = "Expires on $($end.ToString('yyyy-MM-dd')), rotate it before then" }
    }
}

function Test-ExceptionList {
    # Returns a list of problems. An empty list means the file is valid.
    param($Exceptions, $Rules, [datetime]$Now = [datetime]::UtcNow)

    $index = 0
    foreach ($item in @($Exceptions)) {
        $index++
        foreach ($field in 'id', 'rule', 'reason', 'approvedBy', 'expires') {
            $property = $item.PSObject.Properties[$field]
            if (-not $property -or -not "$($property.Value)".Trim()) { "Exception ${index}: '$field' is missing" }
        }
        $covers = $item.PSObject.Properties['covers']
        if ($item.PSObject.Properties['rule'] -and $item.rule -in $AccessRules -and (-not $covers -or -not @($covers.Value | Where-Object { $_ }).Count)) {
            "Exception ${index}: 'covers' must list the accepted permissions or roles"
        }

        $expires = $item.PSObject.Properties['expires']
        if (-not $expires -or -not $expires.Value) { continue }
        try {
            if (((ConvertTo-UtcDate $expires.Value) - $Now).TotalDays -gt $Rules.exceptionMaxDays) {
                "Exception ${index}: ends more than $($Rules.exceptionMaxDays) days from now"
            }
        }
        catch {
            "Exception ${index}: 'expires' is not a date"
        }
    }
}

function Find-AppRisk {
    param(
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)]$Rules,
        [Parameter(Mandatory)]$Permissions,
        $Exceptions = @(),
        [datetime]$Now = [datetime]::UtcNow
    )

    $findings = New-Object System.Collections.Generic.List[object]
    $add = {
        param($id, $name, $kind, $disabled, $rule, $severity, $detail, $access = @(), $keyId = $null)
        $match = @($Exceptions | Where-Object { $_.id -eq $id -and $_.rule -eq $rule })
        $active = @($match | Where-Object { (ConvertTo-UtcDate $_.expires) -gt $Now })
        # access added after the exception was approved isn't accepted
        $extra = @($access | Where-Object { $active.Count -and $_ -notin @($active | ForEach-Object { $_.covers }) })
        if ($extra.Count) { $detail += " (not in the exception: $($extra -join ', '))" }
        $state = if ($active.Count -and -not $extra.Count) { 'accepted' } elseif ($disabled) { 'contained' } else { 'open' }
        if ($match.Count -and -not $active.Count) { $detail += ' (exception has expired)' }
        $findings.Add([pscustomobject]@{
                Id = $id; Name = $name; Kind = $kind; Rule = $rule; Severity = $severity; Detail = $detail; State = $state; KeyId = $keyId
            })
    }

    $principalByAppId = @{}
    foreach ($principal in $Snapshot.ServicePrincipals) { $principalByAppId[$principal.appId] = $principal }

    $enabledUsers = @{}
    foreach ($user in $Snapshot.Users) { if ($user.accountEnabled) { $enabledUsers[$user.id] = $true } }

    $lastUse = @{}
    foreach ($item in @($Snapshot.Activity | Where-Object { $_ })) {
        $sign = $item.PSObject.Properties['lastSignInActivity']
        if ($sign -and $sign.Value) { $lastUse[$item.appId] = ConvertTo-UtcDate $sign.Value.lastSignInDateTime }
    }

    # apps registered in this tenant
    foreach ($app in $Snapshot.Applications) {
        $principal = $principalByAppId[$app.appId]
        $disabled = [bool]($principal -and -not $principal.accountEnabled)
        $target = @($app.appId, $app.displayName, 'app', $disabled)

        foreach ($secret in @($app.passwordCredentials)) {
            $result = Get-KeyFinding $secret 'secret' $Rules $Now
            if ($result) { & $add @target $result.Rule $result.Severity $result.Detail @() $secret.keyId }
        }
        foreach ($certificate in @($app.keyCredentials)) {
            $result = Get-KeyFinding $certificate 'certificate' $Rules $Now
            if ($result) { & $add @target $result.Rule $result.Severity $result.Detail }
        }

        # owners can also be service principals or disabled users, neither can answer for the app
        $people = @(@($app.owners) | Where-Object { $_ -and $enabledUsers.ContainsKey($_.id) })
        if (-not $people.Count) { & $add @target 'no-owner' 'medium' 'No active person owns this app' }

        $created = ConvertTo-UtcDate $app.createdDateTime
        if ($null -ne $Snapshot.Activity -and $principal -and $created -and ($Now - $created).TotalDays -gt $Rules.unusedAfterDays) {
            $last = $lastUse[$app.appId]
            if (-not $last) {
                & $add @target 'unused' 'low' 'No recorded sign-in, review whether it is still needed'
            }
            elseif (($Now - $last).TotalDays -gt $Rules.unusedAfterDays) {
                & $add @target 'unused' 'low' "Last recorded sign-in $($last.ToString('yyyy-MM-dd')), review whether it is still needed"
            }
        }
    }

    $roleValue = @{}
    foreach ($role in $Snapshot.GraphRoles) { $roleValue[$role.id] = $role.value }
    $grants = @{}
    foreach ($grant in $Snapshot.GraphGrants) { $grants[$grant.principalId] = @($grants[$grant.principalId] | Where-Object { $_ }) + $roleValue[$grant.appRoleId] }

    $roleName = @{}
    foreach ($role in $Snapshot.RoleDefinitions) { $roleName[$role.id] = $role.displayName }
    $directoryRoles = @{}
    foreach ($assignment in $Snapshot.RoleAssignments) {
        $directoryRoles[$assignment.principalId] = @($directoryRoles[$assignment.principalId] | Where-Object { $_ }) + $roleName[$assignment.roleDefinitionId]
    }

    # every service principal, including third-party apps and managed identities
    foreach ($principal in $Snapshot.ServicePrincipals) {
        $kind = if ($principal.servicePrincipalType -eq 'ManagedIdentity') { 'managed identity' }
        elseif ($principal.appOwnerOrganizationId -eq $Snapshot.TenantId) { 'app' }
        else { 'external app' }
        $target = @($principal.appId, $principal.displayName, $kind, (-not $principal.accountEnabled))

        # Not visible under "App registrations", so attackers like it. SAML apps have one by design.
        $active = @(@($principal.passwordCredentials) | Where-Object { $_ -and (ConvertTo-UtcDate $_.endDateTime) -gt $Now })
        if ($principal.preferredSingleSignOnMode -ne 'saml') {
            foreach ($secret in $active) {
                & $add @target 'hidden-secret' 'high' 'Has a secret on the enterprise app instead of the app registration' @() $secret.keyId
            }
        }

        if ($principal.appOwnerOrganizationId -in $MicrosoftTenants) { continue }

        $granted = @($grants[$principal.id] | Where-Object { $_ } | Sort-Object -Unique)
        if ($granted.Count) {
            $rated = @($granted | Where-Object { (Get-PermissionSeverity $_ $Permissions) -ne 'low' })
            $worst = @($granted | Group-Object { Get-PermissionSeverity $_ $Permissions } | Sort-Object { $SeverityOrder[$_.Name] })[0]
            if ($worst.Name -ne 'low') {
                & $add @target 'broad-access' $worst.Name "Tenant-wide Graph access: $($worst.Group -join ', ')" $rated
            }
        }

        $roles = @($directoryRoles[$principal.id] | Where-Object { $_ } | Sort-Object -Unique)
        if ($roles.Count) {
            $severity = if (@($roles | Where-Object { $_ -in $Permissions.criticalRoles }).Count) { 'critical' } else { 'high' }
            & $add @target 'directory-role' $severity "Holds a directory role: $($roles -join ', ')" $roles
        }
    }

    # user accounts doing a service account's job
    $mfa = @{}
    foreach ($item in @($Snapshot.Registration | Where-Object { $_ })) { $mfa[$item.id] = [bool]$item.isMfaRegistered }
    foreach ($user in $Snapshot.Users) {
        $login = ($user.userPrincipalName -split '@')[0]
        if (-not @($Rules.serviceAccountPatterns | Where-Object { $login -like $_ }).Count) { continue }

        $severity = 'medium'
        $detail = 'User account used as a service account, replace it with a managed identity or an app'
        if ($mfa.ContainsKey($user.id) -and -not $mfa[$user.id]) {
            $severity = 'high'
            $detail = 'User account used as a service account, with no MFA registered'
        }
        & $add $user.id $login 'user' (-not $user.accountEnabled) 'user-as-service-account' $severity $detail
    }

    $findings | Sort-Object { $SeverityOrder[$_.Severity] }, Name, Rule
}
