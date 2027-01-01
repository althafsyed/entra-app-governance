BeforeAll {
    $root = Split-Path $PSScriptRoot
    Import-Module "$root/src/AppGovernance/AppGovernance.psd1" -Force

    $now = [datetime]::new(2027, 1, 15, 12, 0, 0, [DateTimeKind]::Utc)
    $rules = Get-Content "$root/config/rules.json" -Raw | ConvertFrom-Json
    $permissions = Get-Content "$root/config/permissions.json" -Raw | ConvertFrom-Json
    $tenant = '11111111-1111-1111-1111-111111111111'

    if (-not ('FakeHttpException' -as [type])) {
        Add-Type 'public class FakeResponse { public int StatusCode; }
            public class FakeHttpException : System.Exception { public FakeResponse Response { get; set; } }'
    }

    function Get-Day([int]$Offset) { $now.AddDays($Offset).ToString('yyyy-MM-ddTHH:mm:ssZ') }

    function New-Secret([int]$From, [int]$To) {
        [pscustomobject]@{ keyId = 'key-1'; startDateTime = (Get-Day $From); endDateTime = (Get-Day $To) }
    }

    # a healthy tenant with one app, each test breaks one thing
    function New-Snapshot {
        [pscustomobject]@{
            TenantId          = $tenant
            Applications      = @([pscustomobject]@{
                    id = 'obj-1'; appId = 'app-1'; displayName = 'gov-lab-one'; createdDateTime = (Get-Day -200)
                    passwordCredentials = @(New-Secret -10 80); keyCredentials = @()
                    owners = @([pscustomobject]@{ id = 'user-1' })
                })
            ServicePrincipals = @([pscustomobject]@{
                    id = 'sp-1'; appId = 'app-1'; displayName = 'gov-lab-one'; appOwnerOrganizationId = $tenant
                    accountEnabled = $true; servicePrincipalType = 'Application'
                    passwordCredentials = @(); preferredSingleSignOnMode = $null
                })
            GraphRoles        = @(
                [pscustomobject]@{ id = 'r1'; value = 'RoleManagement.ReadWrite.Directory' }
                [pscustomobject]@{ id = 'r2'; value = 'Directory.Read.All' }
                [pscustomobject]@{ id = 'r3'; value = 'Mail.Read' }
                [pscustomobject]@{ id = 'r4'; value = 'Application.ReadWrite.OwnedBy' }
            )
            GraphGrants       = @()
            RoleAssignments   = @()
            RoleDefinitions   = @(
                [pscustomobject]@{ id = 'd1'; displayName = 'Global Administrator' }
                [pscustomobject]@{ id = 'd2'; displayName = 'Reports Reader' }
            )
            Users             = @([pscustomobject]@{ id = 'user-1'; userPrincipalName = 'alex@contoso.com'; displayName = 'Alex'; accountEnabled = $true })
            Activity          = @([pscustomobject]@{ appId = 'app-1'; lastSignInActivity = [pscustomobject]@{ lastSignInDateTime = (Get-Day -3) } })
            Registration      = @([pscustomobject]@{ id = 'user-1'; isMfaRegistered = $true })
            NotChecked        = @()
        }
    }

    function Invoke-Rule($Snapshot, $Exceptions = @()) {
        @(Find-AppRisk -Snapshot $Snapshot -Rules $rules -Permissions $permissions -Exceptions $Exceptions -Now $now)
    }
}

Describe 'Find-AppRisk' {
    BeforeEach { $snapshot = New-Snapshot }

    It 'finds nothing wrong with a healthy app' {
        Invoke-Rule $snapshot | Should -HaveCount 0
    }

    It 'flags a secret valid from day <From> to <To> as <Rule>' -ForEach @(
        @{ From = -10; To = 720; Rule = 'long-lived-secret'; Severity = 'medium' }
        @{ From = -400; To = 300; Rule = 'old-secret'; Severity = 'high' }
        @{ From = -100; To = -1; Rule = 'expired-secret'; Severity = 'low' }
        @{ From = -100; To = 10; Rule = 'expiring-secret'; Severity = 'low' }
    ) {
        $snapshot.Applications[0].passwordCredentials = @(New-Secret $From $To)
        $result = Invoke-Rule $snapshot
        $result | Should -HaveCount 1
        $result[0].Rule | Should -Be $Rule
        $result[0].Severity | Should -Be $Severity
    }

    It 'accepts a secret valid for exactly the limit' {
        $snapshot.Applications[0].passwordCredentials = @(New-Secret 0 180)
        Invoke-Rule $snapshot | Should -HaveCount 0
    }

    It 'allows certificates a longer life than secrets' {
        $snapshot.Applications[0].keyCredentials = @(New-Secret -10 355)
        Invoke-Rule $snapshot | Should -HaveCount 0
        $snapshot.Applications[0].keyCredentials = @(New-Secret -10 700)
        (Invoke-Rule $snapshot).Rule | Should -Be 'long-lived-certificate'
    }

    It 'flags an app with no owner' {
        $snapshot.Applications[0].owners = @()
        (Invoke-Rule $snapshot).Rule | Should -Be 'no-owner'
    }

    It 'flags an app whose only owner is disabled' {
        $snapshot.Users[0].accountEnabled = $false
        (Invoke-Rule $snapshot).Rule | Should -Be 'no-owner'
    }

    It 'flags an app owned only by another app' {
        $snapshot.Applications[0].owners = @([pscustomobject]@{ id = 'sp-9' })
        (Invoke-Rule $snapshot).Rule | Should -Be 'no-owner'
    }

    It 'rates <Role> as <Severity>' -ForEach @(
        @{ Role = 'r1'; Severity = 'critical' }
        @{ Role = 'r2'; Severity = 'medium' }
        @{ Role = 'r3'; Severity = 'high' }
        @{ Role = 'r4'; Severity = 'high' }
    ) {
        $snapshot.GraphGrants = @([pscustomobject]@{ principalId = 'sp-1'; appRoleId = $Role })
        $result = Invoke-Rule $snapshot
        $result.Rule | Should -Be 'broad-access'
        $result.Severity | Should -Be $Severity
    }

    It 'uses the worst permission when there are several' {
        $snapshot.GraphGrants = @('r2', 'r1', 'r3' | ForEach-Object { [pscustomobject]@{ principalId = 'sp-1'; appRoleId = $_ } })
        $result = Invoke-Rule $snapshot
        $result | Should -HaveCount 1
        $result[0].Severity | Should -Be 'critical'
        $result[0].Detail | Should -BeLike '*RoleManagement.ReadWrite.Directory'
    }

    It 'flags directory roles, <Role> as <Severity>' -ForEach @(
        @{ Role = 'd1'; Severity = 'critical' }
        @{ Role = 'd2'; Severity = 'high' }
    ) {
        $snapshot.RoleAssignments = @([pscustomobject]@{ principalId = 'sp-1'; roleDefinitionId = $Role })
        $result = Invoke-Rule $snapshot
        $result.Rule | Should -Be 'directory-role'
        $result.Severity | Should -Be $Severity
    }

    It 'flags a secret on the service principal, even on a Microsoft app' {
        $snapshot.ServicePrincipals[0].passwordCredentials = @(New-Secret -5 50)
        $snapshot.ServicePrincipals[0].appOwnerOrganizationId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
        (Invoke-Rule $snapshot).Rule | Should -Be 'hidden-secret'
    }

    It 'ignores the signing secret of a SAML app' {
        $snapshot.ServicePrincipals[0].passwordCredentials = @(New-Secret -5 50)
        $snapshot.ServicePrincipals[0].preferredSingleSignOnMode = 'saml'
        Invoke-Rule $snapshot | Should -HaveCount 0
    }

    It 'flags an app that has not signed in for a long time' {
        $snapshot.Activity[0].lastSignInActivity.lastSignInDateTime = Get-Day -120
        (Invoke-Rule $snapshot).Rule | Should -Be 'unused'
    }

    It 'does not call an app unused when it is new or when there is no data' {
        $snapshot.Activity = @()
        (Invoke-Rule $snapshot).Rule | Should -Be 'unused'
        $snapshot.Applications[0].createdDateTime = Get-Day -5
        Invoke-Rule $snapshot | Should -HaveCount 0
        $snapshot.Applications[0].createdDateTime = Get-Day -200
        $snapshot.Activity = $null
        Invoke-Rule $snapshot | Should -HaveCount 0
    }

    It 'stops instead of reporting on broken data' {
        $snapshot.GraphGrants = @([pscustomobject]@{ unexpected = 'x' })
        { Invoke-Rule $snapshot } | Should -Throw
    }

    It 'flags a user account used as a service account' {
        $snapshot.Users += [pscustomobject]@{ id = 'user-2'; userPrincipalName = 'svc-backup@contoso.com'; displayName = 'Backup'; accountEnabled = $true }
        (Invoke-Rule $snapshot).Severity | Should -Be 'medium'
        $snapshot.Registration += [pscustomobject]@{ id = 'user-2'; isMfaRegistered = $false }
        (Invoke-Rule $snapshot).Severity | Should -Be 'high'
    }

    It 'marks findings on a disabled app as contained' {
        $snapshot.Applications[0].owners = @()
        $snapshot.ServicePrincipals[0].accountEnabled = $false
        (Invoke-Rule $snapshot).State | Should -Be 'contained'
    }
}

Describe 'Exceptions' {
    BeforeEach {
        $snapshot = New-Snapshot
        $snapshot.Applications[0].owners = @()
        $exception = [pscustomobject]@{ id = 'app-1'; rule = 'no-owner'; reason = 'Being handed over'; approvedBy = 'althafsyed'; expires = (Get-Day 10) }
    }

    It 'accepts the finding until the end date, then brings it back' {
        (Invoke-Rule $snapshot $exception).State | Should -Be 'accepted'
        $exception.expires = Get-Day -1
        $result = Invoke-Rule $snapshot $exception
        $result.State | Should -Be 'open'
        $result.Detail | Should -BeLike '*exception has expired*'
    }

    It 'covers one rule only' {
        $exception.rule = 'old-secret'
        (Invoke-Rule $snapshot $exception).State | Should -Be 'open'
    }

    It 'accepts only the access that is listed' {
        $snapshot.Applications[0].owners = @([pscustomobject]@{ id = 'user-1' })
        $snapshot.GraphGrants = @([pscustomobject]@{ principalId = 'sp-1'; appRoleId = 'r4' })
        $exception.rule = 'broad-access'
        $exception | Add-Member covers @('Application.ReadWrite.OwnedBy')
        (Invoke-Rule $snapshot $exception).State | Should -Be 'accepted'

        $snapshot.GraphGrants += [pscustomobject]@{ principalId = 'sp-1'; appRoleId = 'r2' }
        $result = Invoke-Rule $snapshot $exception
        $result.State | Should -Be 'open'
        $result.Detail | Should -BeLike '*not in the exception: Directory.Read.All*'
    }

    It 'rejects an access exception that does not list the access' {
        $exception.rule = 'directory-role'
        Test-ExceptionList -Exceptions @($exception) -Rules $rules -Now $now | Should -BeLike "*'covers'*"
        $exception | Add-Member covers @('Reports Reader')
        Test-ExceptionList -Exceptions @($exception) -Rules $rules -Now $now | Should -BeNullOrEmpty
    }

    It 'rejects an exception with <Problem>' -ForEach @(
        @{ Problem = 'no reason'; Field = 'reason'; Value = ' ' }
        @{ Problem = 'no end date'; Field = 'expires'; Value = '' }
        @{ Problem = 'an end date too far away'; Field = 'expires'; Value = '2030-01-01' }
        @{ Problem = 'an invalid date'; Field = 'expires'; Value = 'never' }
    ) {
        Test-ExceptionList -Exceptions @($exception) -Rules $rules -Now $now | Should -BeNullOrEmpty
        $exception.$Field = $Value
        @(Test-ExceptionList -Exceptions @($exception) -Rules $rules -Now $now).Count | Should -BeGreaterThan 0
    }

    It 'keeps the committed exceptions valid' {
        $committed = @(Get-Content "$root/config/exceptions.json" -Raw | ConvertFrom-Json | ForEach-Object { $_ })
        Test-ExceptionList -Exceptions $committed -Rules $rules | Should -BeNullOrEmpty
    }
}

Describe 'ConvertTo-PublicReport' {
    It 'never names anything outside the lab' {
        $snapshot = New-Snapshot
        $snapshot.Applications[0].owners = @()
        $snapshot.Applications[0].displayName = 'Payroll export'
        $report = ConvertTo-PublicReport -Snapshot $snapshot -Findings (Invoke-Rule $snapshot) -Rules $rules -Now $now
        $report -join "`n" | Should -Not -Match 'Payroll|app-1'
        $report | Should -Contain '| 0 | 0 | 1 | 0 |'
    }

    It 'counts accepted risks apart from open ones' {
        $snapshot = New-Snapshot
        $snapshot.Applications[0].owners = @()
        $findings = Invoke-Rule $snapshot
        $findings[0].Name = 'Payroll export'
        $findings[0].State = 'accepted'
        $report = ConvertTo-PublicReport -Snapshot $snapshot -Findings $findings -Rules $rules -Now $now
        $report | Should -Contain '| 0 | 0 | 0 | 0 |'
        $report | Should -Contain 'Accepted, with an end date in config/exceptions.json: 1'
    }

    It 'removes markup and mentions from app names' {
        $snapshot = New-Snapshot
        $snapshot.Applications[0].owners = @()
        $snapshot.Applications[0].displayName = 'gov-lab-`x` @octocat | <img src=x> [a](http://b)'
        $report = (ConvertTo-PublicReport -Snapshot $snapshot -Findings (Invoke-Rule $snapshot) -Rules $rules -Now $now) -join "`n"
        $report | Should -Not -Match '@octocat|<img|\]\(|http://'
    }

    It 'says which checks were skipped' {
        $snapshot = New-Snapshot
        $snapshot.NotChecked = @('Last use of apps (HTTP 403)')
        ConvertTo-PublicReport -Snapshot $snapshot -Findings @() -Rules $rules -Now $now | Should -Contain '- Last use of apps (HTTP 403)'
    }
}

Describe 'New-FixPlan' {
    BeforeEach { $snapshot = New-Snapshot }

    It 'removes a long-lived secret by its ID' {
        $snapshot.Applications[0].passwordCredentials = @(New-Secret -10 720)
        $plan = @(New-FixPlan -Snapshot $snapshot -Findings (Invoke-Rule $snapshot) -Rules $rules)
        $plan | Should -HaveCount 1
        $plan[0].Action | Should -Be 'remove-secret'
        $plan[0].KeyId | Should -Be 'key-1'
        $plan[0].Target | Should -Be 'applications'
    }

    It 'removes a hidden secret from the enterprise app' {
        $snapshot.ServicePrincipals[0].passwordCredentials = @(New-Secret -5 50)
        $plan = @(New-FixPlan -Snapshot $snapshot -Findings (Invoke-Rule $snapshot) -Rules $rules)
        $plan[0].Target | Should -Be 'servicePrincipals'
    }

    It 'disables an app with broad access, once' {
        $snapshot.GraphGrants = @([pscustomobject]@{ principalId = 'sp-1'; appRoleId = 'r2' })
        $snapshot.RoleAssignments = @([pscustomobject]@{ principalId = 'sp-1'; roleDefinitionId = 'd2' })
        $plan = @(New-FixPlan -Snapshot $snapshot -Findings (Invoke-Rule $snapshot) -Rules $rules)
        $plan | Should -HaveCount 1
        $plan[0].Action | Should -Be 'disable'
    }

    It 'leaves apps outside the lab, accepted risks and secrets that only need rotation alone' {
        $snapshot.Applications[0].passwordCredentials = @(New-Secret -10 720)
        $findings = Invoke-Rule $snapshot
        $findings[0].Name = 'Payroll export'
        @(New-FixPlan -Snapshot $snapshot -Findings $findings -Rules $rules) | Should -HaveCount 0
        $findings[0].Name = 'gov-lab-one'
        $findings[0].State = 'accepted'
        @(New-FixPlan -Snapshot $snapshot -Findings $findings -Rules $rules) | Should -HaveCount 0
        $snapshot.Applications[0].passwordCredentials = @(New-Secret -100 10)
        @(New-FixPlan -Snapshot $snapshot -Findings (Invoke-Rule $snapshot) -Rules $rules) | Should -HaveCount 0
    }

    It 'undo turns disabled lab apps back on, and nothing else' {
        $snapshot.ServicePrincipals[0].accountEnabled = $false
        $other = $snapshot.ServicePrincipals[0].PSObject.Copy()
        $other.displayName = 'Payroll export'
        $snapshot.ServicePrincipals += $other
        $plan = @(New-FixPlan -Snapshot $snapshot -Rules $rules -Undo)
        $plan | Should -HaveCount 1
        $plan[0].Action | Should -Be 'enable'
    }
}

Describe 'Invoke-FixPlan' {
    BeforeEach {
        $state = @{ Name = 'gov-lab-one'; Enabled = $true; Secrets = @('key-1'); Writes = @(); Refuse = $false }
        # a tiny fake Entra that remembers changes
        $request = {
            param($method, $url, $body)
            if ($method -ne 'GET') {
                if ($state.Refuse) {
                    $failure = New-Object FakeHttpException
                    $failure.Response = New-Object FakeResponse -Property @{ StatusCode = 403 }
                    throw $failure
                }
                $state.Writes += "$method $url"
                if ($method -eq 'PATCH') { $state.Enabled = $body.accountEnabled }
                else { $state.Secrets = @($state.Secrets | Where-Object { $_ -ne $body.keyId }) }
                return
            }
            [pscustomobject]@{
                displayName = $state.Name; accountEnabled = $state.Enabled
                passwordCredentials = @($state.Secrets | ForEach-Object { [pscustomobject]@{ keyId = $_ } })
            }
        }.GetNewClosure()
        $disable = [pscustomobject]@{ Action = 'disable'; Target = 'servicePrincipals'; AppId = 'app-1'; Name = 'gov-lab-one'; KeyId = $null; Rule = 'broad-access' }
        $remove = [pscustomobject]@{ Action = 'remove-secret'; Target = 'applications'; AppId = 'app-1'; Name = 'gov-lab-one'; KeyId = 'key-1'; Rule = 'old-secret' }
    }

    It 'disables the app and confirms it' {
        $result = Invoke-FixPlan -Plan $disable -Rules $rules -Request $request -RetrySeconds 0
        $result.Status | Should -Be 'done'
        $result.Before | Should -Be 'enabled'
        $result.After | Should -Be 'disabled'
        $state.Writes | Should -Be "PATCH https://graph.microsoft.com/v1.0/servicePrincipals(appId='app-1')"
    }

    It 'removes only the planned secret' {
        $state.Secrets = @('key-1', 'key-2')
        (Invoke-FixPlan -Plan $remove -Rules $rules -Request $request -RetrySeconds 0).Status | Should -Be 'done'
        $state.Secrets | Should -Be 'key-2'
    }

    It 'does nothing when the change was already made' {
        $state.Enabled = $false
        $state.Secrets = @()
        (Invoke-FixPlan -Plan $disable, $remove -Rules $rules -Request $request -RetrySeconds 0).Status | Should -Be 'already done', 'already done'
        $state.Writes | Should -HaveCount 0
    }

    It 'stops if the app is not a lab app, whatever the plan says' {
        $state.Name = 'Payroll export'
        (Invoke-FixPlan -Plan $disable -Rules $rules -Request $request -RetrySeconds 0).Status | Should -Be 'blocked, not a lab app'
        $state.Writes | Should -HaveCount 0
    }

    It 'records a refusal from Entra and carries on' {
        $state.Refuse = $true
        $result = Invoke-FixPlan -Plan $disable, $remove -Rules $rules -Request $request -RetrySeconds 0
        $result | Should -HaveCount 2
        $result[0].Status | Should -Be 'refused by Entra (HTTP 403)'
        $result[0].After | Should -Be 'enabled'
    }

    It 'does not claim success when the change does not show' {
        $stuck = { param($method, $url, $body) if ($method -eq 'GET') { [pscustomobject]@{ displayName = 'gov-lab-one'; accountEnabled = $true; passwordCredentials = @() } } }
        (Invoke-FixPlan -Plan $disable -Rules $rules -Request $stuck -RetrySeconds 0).Status | Should -Be 'not confirmed'
    }
}

Describe 'Graph' {
    It 'reads every page' {
        $request = {
            param($url)
            if ($url -like '*page2') { [pscustomobject]@{ value = @(3) } }
            else { [pscustomobject]@{ value = @(1, 2); '@odata.nextLink' = 'https://graph.microsoft.com/page2' } }
        }
        Invoke-GraphList -Path 'v1.0/x' -Request $request | Should -Be @(1, 2, 3)
    }

    It 'handles an empty result' {
        @(Invoke-GraphList -Path 'v1.0/x' -Request { [pscustomobject]@{ value = @() } }) | Should -HaveCount 0
    }

    It 'retries when Graph is busy and gives up on other errors' {
        $state = @{ Calls = 0; Status = 429 }
        $request = {
            $state.Calls++
            if ($state.Status -eq 403 -or $state.Calls -lt 3) {
                $failure = New-Object FakeHttpException
                $failure.Response = New-Object FakeResponse -Property @{ StatusCode = $state.Status }
                throw $failure
            }
            [pscustomobject]@{ value = @('ok') }
        }.GetNewClosure()
        Invoke-GraphList -Path 'v1.0/x' -Request $request -RetrySeconds 0 | Should -Be 'ok'
        $state.Calls = 0
        $state.Status = 403
        { Invoke-GraphList -Path 'v1.0/x' -Request $request -RetrySeconds 0 } | Should -Throw
        $state.Calls | Should -Be 1
    }

    It 'builds a snapshot and carries on when the optional reports are refused' {
        $request = {
            param($url)
            if ($url -like '*/reports/*') { throw 'refused' }
            if ($url -like '*servicePrincipals(appId*') { return [pscustomobject]@{ id = 'graph'; appRoles = @([pscustomobject]@{ id = 'r1'; value = 'Mail.Read' }) } }
            [pscustomobject]@{ value = @() }
        }
        $result = Get-TenantSnapshot -TenantId $tenant -Request $request
        $result.NotChecked | Should -HaveCount 2
        $result.Activity | Should -BeNullOrEmpty
        $result.GraphRoles[0].value | Should -Be 'Mail.Read'
        Invoke-Rule $result | Should -HaveCount 0
    }

    It 'tells an empty answer apart from a refused one' {
        $request = {
            param($url)
            if ($url -like '*servicePrincipals(appId*') { return [pscustomobject]@{ id = 'graph'; appRoles = @() } }
            [pscustomobject]@{ value = @() }
        }
        $result = Get-TenantSnapshot -TenantId $tenant -Request $request
        $null -eq $result.Activity | Should -BeFalse
        $result.NotChecked | Should -HaveCount 0
        @($result.Applications) | Should -HaveCount 0
    }
}
