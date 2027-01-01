function New-FixPlan {
    # Lab apps only. Missing owners and unused apps need a person, so they're never in the plan.
    param(
        [Parameter(Mandatory)]$Snapshot,
        [object[]]$Findings = @(),
        [Parameter(Mandatory)]$Rules,
        [switch]$Undo
    )

    if ($Undo) {
        foreach ($principal in $Snapshot.ServicePrincipals) {
            if ($principal.accountEnabled -or -not (Test-LabName $principal.displayName $Rules)) { continue }
            [pscustomobject]@{
                Action = 'enable'; Target = 'servicePrincipals'; AppId = $principal.appId; Name = $principal.displayName; KeyId = $null; Rule = 'undo'
            }
        }
        return
    }

    $disabled = @{}
    foreach ($finding in $Findings) {
        if ($finding.State -ne 'open' -or $finding.Kind -eq 'user' -or -not (Test-LabName $finding.Name $Rules)) { continue }

        $action = $null
        $target = 'servicePrincipals'
        switch ($finding.Rule) {
            { $_ -in 'old-secret', 'long-lived-secret', 'expired-secret' } { $action = 'remove-secret'; $target = 'applications' }
            'hidden-secret' { $action = 'remove-secret' }
            { $_ -in 'broad-access', 'directory-role' } {
                if (-not $disabled[$finding.Id]) { $action = 'disable' }
                $disabled[$finding.Id] = $true
            }
        }
        if (-not $action) { continue }

        [pscustomobject]@{
            Action = $action; Target = $target; AppId = $finding.Id; Name = $finding.Name; KeyId = $finding.KeyId; Rule = $finding.Rule
        }
    }
}

function Get-FixState {
    param($App, $Step)
    if ($Step.Action -eq 'remove-secret') {
        if (@($App.passwordCredentials | Where-Object { $_ -and $_.keyId -eq $Step.KeyId }).Count) { 'secret present' } else { 'secret removed' }
    }
    elseif ($App.accountEnabled) { 'enabled' }
    else { 'disabled' }
}

function Invoke-FixPlan {
    # Reads the app before and after every change. $Request takes method, URL and body.
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Plan,
        [Parameter(Mandatory)]$Rules,
        [Parameter(Mandatory)][scriptblock]$Request,
        [int]$MaxAttempts = 6,
        [int]$RetrySeconds = 5
    )

    $wanted = @{ 'remove-secret' = 'secret removed'; disable = 'disabled'; enable = 'enabled' }

    foreach ($step in $Plan) {
        $url = "https://graph.microsoft.com/v1.0/$($step.Target)(appId='$($step.AppId)')"
        $result = [pscustomobject]@{ Name = $step.Name; Action = $step.Action; Rule = $step.Rule; Before = ''; After = ''; Status = '' }
        try {
            $app = & $Request 'GET' $url $null
            $result.Before = $result.After = Get-FixState $app $step

            # the name comes from Entra this time, not from the plan
            if (-not (Test-LabName $app.displayName $Rules)) { $result.Status = 'blocked, not a lab app' }
            elseif ($result.Before -eq $wanted[$step.Action]) { $result.Status = 'already done' }
            else {
                if ($step.Action -eq 'remove-secret') {
                    $null = & $Request 'POST' "$url/removePassword" @{ keyId = $step.KeyId }
                }
                else {
                    $null = & $Request 'PATCH' $url @{ accountEnabled = ($step.Action -eq 'enable') }
                }

                # Entra can take a few seconds to show a change
                $result.Status = 'not confirmed'
                for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
                    $result.After = Get-FixState (& $Request 'GET' $url $null) $step
                    if ($result.After -eq $wanted[$step.Action]) { $result.Status = 'done'; break }
                    Start-Sleep -Seconds $RetrySeconds
                }
            }
        }
        catch {
            $status = Get-HttpStatus $_
            if (-not $status) { throw }
            $result.Status = if ($status -eq 403) { 'refused by Entra (HTTP 403)' } else { "failed (HTTP $status)" }
        }
        $result
    }
}
