# Design decisions

## The scan identity can't change anything

It has four read permissions and only trusts the main branch. Pull requests run offline tests and never reach the tenant.

`AuditLog.Read.All` and `User.Read.All` still expose a lot, so the scan will report itself. That belongs in the exceptions file like any other accepted risk.

## Exceptions use the app ID, not the name

Names aren't unique in Entra. Anyone who can register an app could pick a name that is already excepted.

The IDs are visible in this repository. They aren't credentials, and these apps have no secret to go with them.

## Pipeline apps have no owner

The `no-owner` rule flags them, but adding an owner would make them weaker. An app's owner can add a secret to it and then use its permissions, without going through GitHub or the approval. They get an exception instead, with a person named in `approvedBy`.

## Public report shows lab apps only

Anyone can read issues on a public repository, and a list of weak apps is useful to an attacker. App names are also cleaned before they're printed, because whoever registers an app chooses its name.

## Stop on errors

PowerShell carries on after many errors by default. In a scanner that means missing findings and a clean-looking report, so the module stops instead. Two reports are optional because they depend on licences or a preview API. If one is refused, the report says which check was skipped.

## A disabled owner is no owner

Checking for an empty owner list misses the common case, where the owner has left. Other apps don't count as owners either.

## No azure/login action

The script exchanges the GitHub token for a Graph token itself. It's two HTTP calls, and one less third-party action in a job that can read the directory.

## Severity is about what the app could do

Permissions that can lead to Global Administrator are critical, for example `AppRoleAssignment.ReadWrite.All`, which lets an app grant itself anything else. Other write access and mail or file content is high. Tenant-wide read is medium.
