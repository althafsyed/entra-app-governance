mock_provider "azuread" {
  mock_data "azuread_application_published_app_ids" {
    defaults = {
      result = { MicrosoftGraph = "00000003-0000-0000-c000-000000000000" }
    }
  }

  mock_data "azuread_service_principal" {
    defaults = {
      client_id = "00000003-0000-0000-c000-000000000000"
      object_id = "00000000-0000-0000-0000-0000000000cc"
      app_role_ids = {
        "Application.Read.All"          = "00000000-0000-0000-0000-000000000011"
        "AuditLog.Read.All"             = "00000000-0000-0000-0000-000000000012"
        "RoleManagement.Read.Directory" = "00000000-0000-0000-0000-000000000013"
        "User.Read.All"                 = "00000000-0000-0000-0000-000000000014"
      }
    }
  }
}

variables {
  github_repository = {
    owner         = "contoso"
    owner_id      = 111
    name          = "governance"
    repository_id = 222
  }
}

run "only_main_can_sign_in" {
  command = plan

  assert {
    condition     = azuread_application_federated_identity_credential.scan.subject == "repo:contoso@111/governance@222:ref:refs/heads/main"
    error_message = "The scan identity must trust the main branch only."
  }
}

run "scan_is_read_only" {
  command = plan

  assert {
    condition     = length(azuread_app_role_assignment.scan) > 0 && alltrue([for name in keys(azuread_app_role_assignment.scan) : strcontains(name, ".Read.")])
    error_message = "The scan identity can write."
  }
}
