function Format-PublicText {
    # Anyone who can register an app controls its name. Stop it from adding markup or mentions.
    param([string]$Text)
    ($Text -replace '[^\w .,:()\-]', '').Trim()
}

function ConvertTo-PublicReport {
    # The repository is public: details for lab objects only, everything else as totals.
    param(
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings,
        [Parameter(Mandatory)]$Rules,
        [datetime]$Now = [datetime]::UtcNow
    )

    $prefix = "$($Rules.publicNamePrefix)*"
    # service account users are named svc-gov-lab-*
    $isLab = { param($name) $name -like $prefix -or $name -like "svc-$prefix" }
    $lab = @($Findings | Where-Object { & $isLab $_.Name })
    $rest = @($Findings | Where-Object { -not (& $isLab $_.Name) })
    $other = @($rest | Where-Object { $_.State -eq 'open' })
    $accepted = @($rest | Where-Object { $_.State -eq 'accepted' })

    "Scan of $($Now.ToString('yyyy-MM-dd HH:mm')) UTC: $(@($Snapshot.Applications).Count) app registrations, $(@($Snapshot.ServicePrincipals).Count) service principals."
    ''
    '### Lab apps'
    ''
    if ($lab.Count) {
        '| Severity | Name | Rule | Finding | State |'
        '| --- | --- | --- | --- | --- |'
        foreach ($finding in $lab) {
            "| $($finding.Severity) | ``$(Format-PublicText $finding.Name)`` | $($finding.Rule) | $(Format-PublicText $finding.Detail) | $($finding.State) |"
        }
    }
    else { 'No findings.' }
    ''
    '### Everything else in the tenant'
    ''
    'Totals of open findings only, because this repository is public.'
    ''
    '| Critical | High | Medium | Low |'
    '| --- | --- | --- | --- |'
    $counts = foreach ($level in 'critical', 'high', 'medium', 'low') { @($other | Where-Object { $_.Severity -eq $level }).Count }
    "| $($counts -join ' | ') |"
    if ($accepted.Count) {
        ''
        "Accepted, with an end date in config/exceptions.json: $($accepted.Count)"
    }

    if (@($Snapshot.NotChecked).Count) {
        ''
        '### Not checked in this run'
        ''
        foreach ($item in $Snapshot.NotChecked) { "- $(Format-PublicText $item)" }
    }
}
