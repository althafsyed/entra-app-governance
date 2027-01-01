$GraphAppId = '00000003-0000-0000-c000-000000000000'

function Get-GitHubGraphToken {
    # Swaps the GitHub OIDC token for a Graph token. No secret involved.
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ClientId
    )

    if (-not $env:ACTIONS_ID_TOKEN_REQUEST_URL) {
        throw 'No GitHub OIDC endpoint. The job needs "id-token: write".'
    }

    $github = Invoke-RestMethod -Uri "$($env:ACTIONS_ID_TOKEN_REQUEST_URL)&audience=api://AzureADTokenExchange" `
        -Headers @{ Authorization = "Bearer $($env:ACTIONS_ID_TOKEN_REQUEST_TOKEN)" }

    $response = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" -Body @{
        client_id             = $ClientId
        scope                 = 'https://graph.microsoft.com/.default'
        grant_type            = 'client_credentials'
        client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        client_assertion      = $github.value
    }
    $response.access_token
}

function Get-HttpStatus {
    param($ErrorRecord)
    $response = $ErrorRecord.Exception.PSObject.Properties['Response']
    if ($response -and $response.Value) { return [int]$response.Value.StatusCode }
    0
}

function Invoke-GraphList {
    # Reads every page. $Request takes a URL and returns the parsed response.
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][scriptblock]$Request,
        [int]$MaxAttempts = 5,
        [int]$RetrySeconds = 10
    )

    $url = "https://graph.microsoft.com/$Path"
    while ($url) {
        $page = $null
        for ($attempt = 1; $null -eq $page; $attempt++) {
            try {
                $page = & $Request $url
            }
            catch {
                $status = Get-HttpStatus $_
                if ($status -notin 429, 500, 502, 503, 504 -or $attempt -ge $MaxAttempts) { throw }
                Start-Sleep -Seconds ($RetrySeconds * $attempt)
            }
        }

        if ($page.PSObject.Properties['value']) { $page.value } else { $page }

        $next = $page.PSObject.Properties['@odata.nextLink']
        $url = if ($next) { $next.Value } else { $null }
    }
}

function Get-TenantSnapshot {
    # GET requests only. Collects everything the rules need, so the rules never call Graph.
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][scriptblock]$Request
    )

    $notChecked = @()
    $read = { param($path) @(Invoke-GraphList -Path $path -Request $Request) }

    $graph = & $read "v1.0/servicePrincipals(appId='$GraphAppId')?`$select=id,appRoles"

    # These two depend on licences and a preview API. Carry on without them, but say so in the report.
    $activity = $null
    try {
        $activity = @(& $read 'beta/reports/servicePrincipalSignInActivities')
    }
    catch {
        $notChecked += "Last use of apps (HTTP $(Get-HttpStatus $_))"
    }

    $registration = $null
    try {
        $registration = @(& $read 'v1.0/reports/authenticationMethods/userRegistrationDetails?$select=id,isMfaRegistered')
    }
    catch {
        $notChecked += "MFA registration of service accounts (HTTP $(Get-HttpStatus $_))"
    }

    [pscustomobject]@{
        TenantId          = $TenantId
        Applications      = @(& $read 'v1.0/applications?$select=id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials&$expand=owners($select=id)&$top=999')
        ServicePrincipals = @(& $read 'v1.0/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,accountEnabled,servicePrincipalType,passwordCredentials,preferredSingleSignOnMode&$top=999')
        GraphRoles        = @($graph[0].appRoles)
        GraphGrants       = @(& $read "v1.0/servicePrincipals/$($graph[0].id)/appRoleAssignedTo?`$top=999")
        RoleAssignments   = @(& $read 'v1.0/roleManagement/directory/roleAssignments?$select=principalId,roleDefinitionId')
        RoleDefinitions   = @(& $read 'v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName')
        Users             = @(& $read 'v1.0/users?$select=id,userPrincipalName,displayName,accountEnabled&$top=999')
        Activity          = $activity
        Registration      = $registration
        NotChecked        = $notChecked
    }
}
