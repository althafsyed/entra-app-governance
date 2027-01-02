# Live tests

Run against the lab tenant on 1 January 2027, and test 7 a day later, with the apps from `lab/New-LabApps.ps1`. Times are UTC unless they say IST (UTC+5:30).

| # | Test | Expected | Result |
| --- | --- | --- | --- |
| 1 | Scan the lab apps | Every planted problem is found | Passed, 5 of 5 |
| 2 | Scan `gov-lab-healthy` | No finding | Passed |
| 3 | Start a fix and reject it | Nothing changes | Passed |
| 4 | Approve the fix, then sign in as `gov-lab-broad-access` | Sign-in fails | Passed, after a delay |
| 5 | Undo, then sign in again | Sign-in works | Passed |
| 6 | Fix `gov-lab-not-mine`, which the fix identity doesn't own | Entra refuses | Passed |
| 7 | Let an exception expire | The finding comes back | Passed |
| 8 | Add a long-lived secret when the app policy is on | Entra refuses | Passed |

## 1 and 2. Scan

[Run](https://github.com/althafsyed/entra-app-governance/actions/runs/53139963122), 12:42. Five apps have a planted problem and all five were found. `gov-lab-healthy` has an owner and a 90-day secret, and isn't in the list.

![Report with five findings](screenshots/01-scan-finds-planted-problems.png)

## 3. Rejected fix

[Run](https://github.com/althafsyed/entra-app-governance/actions/runs/53140193181), rejected at 12:47. The plan had four changes. `gov-lab-no-owner` isn't one of them, because a person has to pick the owner.

![Fix waiting for approval](screenshots/02-fix-waiting-for-approval.png)

![Fix rejected](screenshots/03-fix-rejected.png)

The apply job didn't run a single step. The sign-in still worked and the [next scan](https://github.com/althafsyed/entra-app-governance/actions/runs/53140622668) had the same five findings.

## 4 and 6. Approved fix

[Run](https://github.com/althafsyed/entra-app-governance/actions/runs/53140759810), 12:52. Three changes were made. Entra refused the fourth one, although the plan was approved, because the fix identity doesn't own `gov-lab-not-mine`. That makes the run red, which is right: part of the approved plan didn't happen.

![Three changes done, one refused](screenshots/04-fix-result.png)

Disabling the app didn't block it at once. Sign-ins with its secret, from `lab/Test-LabAppSignIn.ps1`, in IST:

```text
18:17:48  sign-in WORKED
18:22:04  fix finished
18:22:33  sign-in WORKED
18:23:17  sign-in WORKED
18:23:52  sign-in FAILED (AADSTS7000112)
```

So new sign-ins kept working for at least 73 seconds after the fix finished, and were blocked by 108 seconds. This only tests new sign-ins. A token issued before that stays valid until it expires, [normally 60 to 90 minutes](https://learn.microsoft.com/en-us/security/saf/scenarios/minimize-damage/ai-enabled-attacks-contain-recover).

## 5. Undo

[Run](https://github.com/althafsyed/entra-app-governance/actions/runs/53141351743), 12:56. Only the disabled app is in the plan, removed secrets can't come back. At 18:27:06 IST the sign-in worked again.

![Undo result](screenshots/05-undo-result.png)

## 7. Expired exception

`config/exceptions.json` accepted the finding on `gov-lab-not-mine` until 2 January 2027. The [scan that day](https://github.com/althafsyed/entra-app-governance/actions/runs/53284280598), started by hand at 10:24, listed it as open again:

```text
Valid for 730 days, limit is 180 (exception has expired)
```

I removed the exception afterwards.

## 8. Secret policy

`lab/Set-SecretPolicy.ps1` put the 180-day policy on the six lab apps, then `lab/Test-SecretPolicy.ps1` tried to add two secrets to `gov-lab-healthy` at 18:29 IST. I left the policy ID out.

```text
18:29:07  730-day secret: REFUSED - Credential lifetime exceeds the max value allowed as per assigned policy
18:29:08  90-day secret: ADDED
                 removed again
```
