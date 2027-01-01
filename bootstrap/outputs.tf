output "scan_client_id" {
  description = "Client ID for the AZURE_SCAN_CLIENT_ID secret."
  value       = azuread_application.scan.client_id
}

output "fix_client_id" {
  description = "Client ID for the AZURE_FIX_CLIENT_ID secret."
  value       = azuread_application.fix.client_id
}
