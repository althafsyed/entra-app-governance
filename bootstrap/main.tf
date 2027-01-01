locals {
  repository = var.github_repository

  # GitHub's ID-based subject, default for repositories created since 15 July 2026
  subject_prefix = "repo:${local.repository.owner}@${local.repository.owner_id}/${local.repository.name}@${local.repository.repository_id}"

  scan_permissions = toset([
    "Application.Read.All",
    "AuditLog.Read.All",
    "RoleManagement.Read.Directory",
    "User.Read.All",
  ])
}

data "azuread_application_published_app_ids" "well_known" {}

data "azuread_service_principal" "graph" {
  client_id = data.azuread_application_published_app_ids.well_known.result["MicrosoftGraph"]
}

# OIDC only, no client secrets
resource "azuread_application" "scan" {
  display_name            = "appgov-github-scan"
  description             = "Read-only scan from GitHub Actions, ${local.repository.owner}/${local.repository.name}"
  sign_in_audience        = "AzureADMyOrg"
  prevent_duplicate_names = true

  required_resource_access {
    resource_app_id = data.azuread_service_principal.graph.client_id

    dynamic "resource_access" {
      for_each = local.scan_permissions

      content {
        id   = data.azuread_service_principal.graph.app_role_ids[resource_access.value]
        type = "Role"
      }
    }
  }
}

resource "azuread_service_principal" "scan" {
  client_id = azuread_application.scan.client_id
}

# main only, a pull request can't reach the tenant
resource "azuread_application_federated_identity_credential" "scan" {
  # checkov:skip=CKV_AZURE_249:subject is computed, covered by tests/bootstrap.tftest.hcl
  application_id = azuread_application.scan.id
  display_name   = "github-main"
  issuer         = "https://token.actions.githubusercontent.com"
  audiences      = ["api://AzureADTokenExchange"]
  subject        = "${local.subject_prefix}:ref:refs/heads/main"
}

# admin consent
resource "azuread_app_role_assignment" "scan" {
  for_each = local.scan_permissions

  app_role_id         = data.azuread_service_principal.graph.app_role_ids[each.value]
  principal_object_id = azuread_service_principal.scan.object_id
  resource_object_id  = data.azuread_service_principal.graph.object_id
}
