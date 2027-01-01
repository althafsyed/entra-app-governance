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
