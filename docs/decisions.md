# Design decisions

## The scan identity can't change anything

It has four read permissions and only trusts the main branch. Pull requests run offline tests and never reach the tenant.

`AuditLog.Read.All` and `User.Read.All` still expose a lot, so the scan will report itself. That belongs in the exceptions file like any other accepted risk.

## Exceptions use the app ID, not the name

Names aren't unique in Entra. Anyone who can register an app could pick a name that is already excepted.

The IDs are visible in this repository. They aren't credentials, and these apps have no secret to go with them.

## The fix identity can't remove permissions

Removing an app permission needs `AppRoleAssignment.ReadWrite.All`, which can also grant any permission to any app, including itself. That would make the fix job the most dangerous app in the tenant. It disables the app instead, and an admin removes the permission.

Owning an app is also enough to add a secret to it. So no lab app gets a permission that can change the tenant, otherwise the fix identity could borrow it.

## Two limits on what gets fixed

The code only plans changes for names starting with `gov-lab-`, and checks the name again in Entra right before each change. Entra enforces ownership on its own. `gov-lab-not-mine` is a lab app the fix identity doesn't own, so the second limit can be tested: the plan includes it and Entra should refuse.

## The approved plan is the plan that runs

The plan is passed on from the first job, not worked out again after approval. If an app changed in between, the change is skipped or recorded as already done.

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
