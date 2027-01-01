@{
    RootModule        = 'AppGovernance.psm1'
    ModuleVersion     = '0.2.0'
    GUID              = '5d0c6b1e-3f0a-4f53-9a55-6f0f6f0d8a31'
    Author            = 'Althaf Syed'
    Description       = 'Finds and fixes risky app registrations and service accounts in Microsoft Entra ID.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Get-GitHubGraphToken'
        'Invoke-GraphList'
        'Get-TenantSnapshot'
        'Find-AppRisk'
        'Test-ExceptionList'
        'ConvertTo-PublicReport'
        'New-FixPlan'
        'Invoke-FixPlan'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
