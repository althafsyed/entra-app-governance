# entra-app-governance

Finds risky app registrations and service accounts in a Microsoft Entra ID tenant.

Apps and service accounts can't do MFA, so Conditional Access for users doesn't cover them. They also outlive the people who made them. This scan looks for the usual leftovers: old secrets, apps nobody owns, apps with far more access than they need, and user accounts that are really service accounts.

**Status:** the scan runs every day against the lab tenant and updates [the report](https://github.com/althafsyed/entra-app-governance/issues/2). The fix job has run on the lab apps with approval, rejection and undo. Results and screenshots are in [live tests](docs/live-tests.md).

The first scan found two critical apps, and both were mine: the deploy identities of [zero-trust-entra-terraform](https://github.com/althafsyed/zero-trust-entra-terraform). They can change PIM for Groups, which is enough to reach an admin role. They need that to do their job, so it's recorded as an accepted risk with an end date.

## How it works

```mermaid
flowchart LR
  gh[GitHub Actions, daily] -->|OIDC, read-only| msgraph[Microsoft Graph]
  msgraph --> snap[snapshot]
  snap --> rules[rules]
  cfg[config/] --> rules
  rules --> report[GitHub issue]
  rules --> plan[fix plan]
  plan --> gate{approval}
  gate -->|can only change apps it owns| fix[fix]
  fix --> lab[lab apps]
```

The scan takes a snapshot of the tenant first and then runs the rules on it. The rules never call Graph, so they can be tested without a tenant.

The repository is public. The report shows details for lab objects only, which start with `gov-lab-`. Everything else is counted, not named.

## Rules

| Rule | Severity | Finds |
| --- | --- | --- |
| `broad-access` | medium to critical | Graph application permissions that cover the whole tenant |
| `directory-role` | high, critical | An app holding an Entra role such as Global Administrator |
| `hidden-secret` | high | A secret on the enterprise app, which the App registrations page doesn't show |
| `old-secret` | high | A secret in use for more than 180 days |
| `long-lived-secret` | medium | A secret valid for more than 180 days |
| `long-lived-certificate` | medium | A certificate valid for more than 400 days |
| `no-owner` | medium | No owner, or only disabled users and other apps |
| `user-as-service-account` | medium, high | A `svc-` user. High if it has no MFA registered |
| `unused` | low | No recorded sign-in for 90 days |
| `expired-*`, `expiring-*` | low | Secrets and certificates to clean up or rotate |

Limits are in [config/rules.json](config/rules.json) and the permission levels in [config/permissions.json](config/permissions.json).

To accept a risk, add it to `config/exceptions.json` with a reason, who approved it and an end date at most 180 days away. When the date passes the finding comes back. For `broad-access` and `directory-role` the exception also lists what is accepted, so the finding comes back if the app gets more access later.

```json
[
  {
    "app": "name, for the reader",
    "id": "application (client) ID",
    "rule": "broad-access",
    "covers": ["Policy.Read.All"],
    "reason": "why this is needed",
    "approvedBy": "github login",
    "expires": "2027-06-01"
  }
]
```

## Fixes

The Fix workflow plans changes with the read-only identity, waits for approval and then applies them with a second identity. That one holds `Application.ReadWrite.OwnedBy` and owns only the lab apps, so Entra refuses to let it change anything else.

| Finding | Fix |
| --- | --- |
| `old-secret`, `long-lived-secret`, `expired-secret`, `hidden-secret` | Remove the secret. It can't be restored. |
| `broad-access`, `directory-role` | Disable the app. Run the workflow with `undo` to turn it back on. |
| `no-owner`, `unused`, `expiring-*`, `user-as-service-account` | None. These need a person to decide. |

Every change is checked afterwards, and the result is added to the report issue.

![Three changes done, one refused by Entra](docs/screenshots/04-fix-result.png)

The last line is the limit at work. That app isn't owned by the fix identity, so Entra refused the change even though it was approved.

To stop the problem from coming back, `lab/Set-SecretPolicy.ps1` makes Entra refuse long-lived secrets on the lab apps.

## Run it

On your own machine, read-only. It writes the full list, with names, to `app-scan.csv` in your user folder.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
.\Invoke-AppScan.ps1 -Interactive -TenantId YOUR-TENANT.onmicrosoft.com
```

For the daily scan see [docs/setup.md](docs/setup.md). Tests:

```powershell
Invoke-Pester tests
```

## Limits

- Only Microsoft Graph application permissions are rated. Delegated permissions and other APIs aren't.
- It shows what an app is allowed to do, not what it does. An app can hold `Mail.Read` for a good reason.
- The last sign-in date comes from a preview report, so `unused` only asks for a review.
- Service accounts are recognised by name.
- Disabling an app isn't instant. In my test new sign-ins were blocked within two minutes, and a token issued earlier keeps working until it expires.

See also [design decisions](docs/decisions.md) and [live tests](docs/live-tests.md).
