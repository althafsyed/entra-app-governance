# Can change apps it owns and nothing else. lab/New-LabApps.ps1 makes it an owner of the lab apps.
# It can't remove permissions: that needs AppRoleAssignment.ReadWrite.All, which can also grant them.
resource "azuread_application" "fix" {
  display_name            = "appgov-github-fix"
  description             = "Approved fixes from GitHub Actions, ${local.repository.owner}/${local.repository.name}"
  sign_in_audience        = "AzureADMyOrg"
  prevent_duplicate_names = true

  required_resource_access {
    resource_app_id = data.azuread_service_principal.graph.client_id

    resource_access {
      id   = data.azuread_service_principal.graph.app_role_ids["Application.ReadWrite.OwnedBy"]
      type = "Role"
    }
  }
}

resource "azuread_service_principal" "fix" {
  client_id = azuread_application.fix.client_id
}

# the "fix" environment on GitHub needs a reviewer
resource "azuread_application_federated_identity_credential" "fix" {
  # checkov:skip=CKV_AZURE_249:subject is computed, covered by tests/bootstrap.tftest.hcl
  application_id = azuread_application.fix.id
  display_name   = "github-fix-environment"
  issuer         = "https://token.actions.githubusercontent.com"
  audiences      = ["api://AzureADTokenExchange"]
  subject        = "${local.subject_prefix}:environment:fix"
}

resource "azuread_app_role_assignment" "fix" {
  app_role_id         = data.azuread_service_principal.graph.app_role_ids["Application.ReadWrite.OwnedBy"]
  principal_object_id = azuread_service_principal.fix.object_id
  resource_object_id  = data.azuread_service_principal.graph.object_id
}
