# Setup

Commands are for Windows PowerShell.

## 1. Create the scan identity

Sign in as a Global Administrator. This creates one app registration with read-only permissions and no secret.

```powershell
az login --tenant YOUR-TENANT.onmicrosoft.com --allow-no-subscriptions
cd bootstrap
Copy-Item terraform.tfvars.example terraform.tfvars
```

Fill in `terraform.tfvars`. The IDs come from:

```powershell
gh api repos/OWNER/entra-app-governance --jq '{owner_id: .owner.id, repository_id: .id}'
```

```powershell
terraform init
terraform plan "-out=bootstrap.tfplan"
terraform apply bootstrap.tfplan
```

The state file stays on your machine. It has no secrets in it, but keep a backup.

## 2. Tell GitHub about it

```powershell
$repo = "OWNER/entra-app-governance"
gh secret set AZURE_TENANT_ID --repo $repo --body (az account show --query tenantId --output tsv)
gh secret set AZURE_SCAN_CLIENT_ID --repo $repo --body (terraform output -raw scan_client_id)
gh variable set PIPELINE_ENABLED --repo $repo --body true
```

These aren't passwords. They're stored as secrets so they stay out of public logs.

## 3. Run the scan

```powershell
gh workflow run scan.yml --repo $repo
```

It also runs every day at 04:40 UTC. The result is in an issue called "App governance report".

## 4. Turn on fixes

The fix identity is created by the same bootstrap as the scan identity. Its workflow needs a GitHub environment called `fix` with a reviewer. Create it before the secret, so there is no moment when it runs without approval.

```powershell
$id = gh api user --jq .id
Set-Content fix-environment.json -Encoding ascii -Value "{""reviewers"":[{""type"":""User"",""id"":$id}],""deployment_branch_policy"":{""protected_branches"":false,""custom_branch_policies"":true}}"
gh api -X PUT repos/$repo/environments/fix --input fix-environment.json
gh api repos/$repo/environments/fix/deployment-branch-policies -f name=main
gh secret set AZURE_FIX_CLIENT_ID --repo $repo --body (terraform output -raw fix_client_id)
```

## 5. Create the lab apps

Six apps, five with a planted problem and one healthy. Look at the `-WhatIf` output first.

```powershell
cd ..\lab
$fix = terraform "-chdir=..\bootstrap" output -raw fix_client_id
.\New-LabApps.ps1 -TenantId YOUR-TENANT.onmicrosoft.com -FixClientId $fix -WhatIf
.\New-LabApps.ps1 -TenantId YOUR-TENANT.onmicrosoft.com -FixClientId $fix
```

`Remove-LabApps.ps1` deletes them again.

## 6. Limit new secrets

An app management policy makes Entra refuse secrets valid for more than 180 days. It's assigned to the lab apps one by one, the tenant-wide policy stays as it is.

```powershell
.\Set-SecretPolicy.ps1 -TenantId YOUR-TENANT.onmicrosoft.com
.\Test-SecretPolicy.ps1 -TenantId YOUR-TENANT.onmicrosoft.com
```

The policy can take a while to work. `Set-SecretPolicy.ps1 -Remove` deletes it. Secrets that already exist aren't affected, so create the lab apps first.
