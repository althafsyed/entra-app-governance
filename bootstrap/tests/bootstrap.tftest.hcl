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
        "Application.ReadWrite.OwnedBy" = "00000000-0000-0000-0000-000000000015"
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

run "fix_needs_the_github_environment" {
  command = plan

  assert {
    condition     = azuread_application_federated_identity_credential.fix.subject == "repo:contoso@111/governance@222:environment:fix"
    error_message = "The fix identity can be used without approval."
  }
}

run "fix_can_only_change_apps_it_owns" {
  command = plan

  assert {
    condition     = azuread_app_role_assignment.fix.app_role_id == "00000000-0000-0000-0000-000000000015"
    error_message = "The fix identity must hold Application.ReadWrite.OwnedBy and nothing else."
  }

  assert {
    condition     = length(azuread_application.fix.required_resource_access) == 1 && length(one(azuread_application.fix.required_resource_access).resource_access) == 1
    error_message = "The fix identity asks for more than one permission."
  }
}
