variable "github_repository" {
  description = "The repository allowed to sign in. IDs: gh api repos/OWNER/REPO --jq '{owner_id: .owner.id, repository_id: .id}'"
  type = object({
    owner         = string
    owner_id      = number
    name          = string
    repository_id = number
  })
}
