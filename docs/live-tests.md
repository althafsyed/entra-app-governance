# Live tests

Run against the lab tenant with the apps from `lab/New-LabApps.ps1`.

| # | Test | Expected | Result |
| --- | --- | --- | --- |
| 1 | Scan the lab apps | Every planted problem is found | Not run |
| 2 | Scan `gov-lab-healthy` | No finding | Not run |
| 3 | Start a fix and reject it | Nothing changes | Not run |
| 4 | Approve the fix, then sign in as `gov-lab-broad-access` | Sign-in fails | Not run |
| 5 | Undo, then sign in again | Sign-in works | Not run |
| 6 | Fix `gov-lab-not-mine`, which the fix identity doesn't own | Entra refuses | Not run |
| 7 | Let an exception expire | The finding comes back | Not run |
| 8 | Add a long-lived secret when the app policy is on | Entra refuses | Policy not built yet |
