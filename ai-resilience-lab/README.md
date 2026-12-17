# AI resilience lab: automated workload identity containment

A companion to the EZCloudInfo article **When AI Attacks at Machine Speed, Can We Automate Cyber Containment?** ([EZCloudInfo](https://ezcloudinfo.com/)). Reproduce a controlled Microsoft Entra workload identity experiment using synthetic data, a local Python API, and an operator approved PowerShell response playbook.

> **Isolated test tenant only.** The playbook changes the enabled state of one explicitly approved enterprise application. Do not run it in production or against real workloads. The alert is simulated; the playbook is not an autonomous detection or production SOAR integration. No live credentials, tenant IDs, or evidence files are included.

## Files

| File | Purpose |
| --- | --- |
| [resilience_lab_api.py](resilience_lab_api.py) | Original loopback API for baseline token validation and the initial manual experiment. |
| [resilience_lab_api_containment.py](resilience_lab_api_containment.py) | Updated loopback API with scoped resource denial and a persistent token issuance cutoff. |
| [Invoke-ResilienceContainment-v2.ps1](Invoke-ResilienceContainment-v2.ps1) | Tested orchestration: preview, containment, and controlled restoration with operator approval. |
| [Test-ResilienceContainment.ps1](Test-ResilienceContainment.ps1) | Read-only companion diagnostic for independently checking identity and resource enforcement. This packaged implementation has not itself been executed in the lab; the equivalent inline diagnostic was. |
| [requirements.txt](requirements.txt) | Python dependency for JWT signature validation. |

Download individual files using GitHub's raw file download action, or use **Code → Download ZIP** from the repository root and extract this folder. Run scripts from a dedicated local directory that only authorized operators and the local API process can access.

## Prerequisites and safeguards

- A dedicated nonproduction Microsoft Entra tenant and two single tenant app registrations. The client enterprise application must have the exact display name `AI-Resilience-Lab-Client`; create a separate dedicated API (for example `AI-Resilience-Lab-API`). Never reuse production identities.
- Configure the API's Application ID URI as `api://<API application ID>`. Define the enabled application role `Lab.Data.Read` (allowed member type: Applications). Assign that custom application permission to the client and grant administrator consent only for the test API as appropriate. Require assignment on the API enterprise application. The client needs no Microsoft Graph application permissions.
- Create a short lived secret for the dedicated client. Keep its **value** private. The scripts prompt for it without echoing it. Use no real business data or credentials in the lab.
- Record the tenant ID, client application (client) ID, API application (client) ID, and the **client enterprise application Object ID**, not the app registration Object ID. Use the same values throughout.
- Python 3.13 (the version used in the lab), PowerShell 7, and the `Microsoft.Graph.Authentication` module. The local API binds only to `127.0.0.1:8765`; no Azure hosting is needed.
- Use a lab operator with appropriate administrative authority. Preview requests delegated `Application.Read.All`; containment and restoration request delegated `Application.ReadWrite.All`, a broad permission. Review consent and do not grant it casually. Use `Preview` first. The playbook checks the tenant, target application identifiers, display name and local policy before requesting an explicit write approval.
- Keep all policy, evidence and credential files local. Do not commit them. Do not run concurrent playbooks or edit the policy during a run. Verify actual API behavior rather than relying solely on administrative state.

## Run the experiment

### 1. Prepare the local environment

From the extracted folder, install the Python dependency (ideally in a dedicated virtual environment):

```powershell
py -3.13 -m pip install -r requirements.txt
Get-Module Microsoft.Graph.Authentication -ListAvailable
```

If the Microsoft Graph Authentication module is missing, review and install it for the current user:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

Follow your organization's script signing and execution policies. Do not bypass them merely to run downloaded scripts.

### 2. Start the protected API

```powershell
py -3.13 resilience_lab_api_containment.py
```

Enter the tenant, API application and client application IDs. If prompted, type `INITIALIZE` to explicitly create the local policy. Leave this terminal running. An existing policy is not automatically reset.

The original `resilience_lab_api.py` is provided to reproduce the earlier baseline experiment described in the article. Run only one API at a time; stop the original before starting the containment version. The original validates tokens but does not implement the resource containment policy.

### 3. Preview the approved target

In a separate PowerShell 7 terminal in the same folder:

```powershell
.\Invoke-ResilienceContainment-v2.ps1 -Mode Preview
```

Enter the four identifiers, use the approved client application ID as the simulated alert target, and confirm the isolated tenant by typing `TEST`. Preview reads state without changing the Graph service principal or resource policy. Verify the app name and state. A deliberate negative test can use the API application ID as the simulated alert target in `Preview`; the script must reject it without a write.

If prior testing left the client disabled or the API blocked, use the controlled restoration step below to establish a working baseline before containment. Do not manually clear the cutoff or unblock the policy.

### 4. Contain and verify

```powershell
.\Invoke-ResilienceContainment-v2.ps1 -Mode Contain
```

Supply the same lab identifiers and the matching simulated alert target. Type `TEST`, authenticate as the approved operator, check the target and type `CONTAIN` only if you intend to change the single lab client. Enter the temporary secret value when prompted. The script confirms HTTP 200 baseline access, records the scoped resource block, disables the client service principal through Graph and checks both enforcement outcomes.

The initial version 2 retry window may be too short to observe identity enforcement. An `INCOMPLETE` or `NOT VERIFIED` result is **not** a success, and the resource block must be retained. Do not keep rerunning containment or restore access to make the output green. Inspect current state and evidence. If the scoped block has been applied and the operator has confirmed the isolated lab remains contained, use the read-only companion diagnostic:

```powershell
.\Test-ResilienceContainment.ps1
```

The companion polls at bounded intervals; it does not change Microsoft Graph or local policy. A token endpoint HTTP 400 with error `7000112` confirms the expected disabled application outcome. A protected API HTTP 403 with `client_contained` confirms the scoped resource block on an otherwise authorized token. If no token is returned during the independent test, use the earlier original-token denial evidence to establish the resource outcome separately. Investigate unexpected errors rather than treating all failures as containment.

### 5. Restore only with explicit approval

```powershell
.\Invoke-ResilienceContainment-v2.ps1 -Mode Restore
```

Confirm the correct tenant and client; enter `RESTORE` only when approved. The playbook keeps the local resource blocked while a recovery cutoff is recorded, re-enables the identity, and waits for a verified candidate token with an issuance timestamp satisfying that cutoff. It verifies HTTP 200 and retains the cutoff before reporting recovery verified. If verification fails, inspect the state and keep the resource protected.

Review local evidence (`resilience_lab_evidence.jsonl`) alongside Entra audit and service principal sign-in logs. Keep identifiers, tokens and secrets out of public evidence. Remove the temporary lab credential when no longer needed, review the broad delegated Graph grant with the tenant owner, and stop the Python process. Retain the dedicated registrations if needed for later exercises.

## What the actual test demonstrated

17 December 2026, UTC:

| Observation | Result |
| --- | --- |
| Baseline API access | HTTP 200 at 15:05:28 |
| Local resource containment applied | 15:05:28 |
| Disabled client service principal confirmed | 15:05:29 |
| Original token denied | HTTP 403 `client_contained` at 15:05:55 |
| Initial identity verification | Incomplete within the short retry window |
| Independent token endpoint verification | HTTP 400, `7000112` at 15:16:00 |
| Out of scope alert rejected | 16:10:42 |
| Final approved recovery verified | HTTP 200 at 16:17:40; prior cutoff retained |

The first observed identity denial was about 10 minutes and 31 seconds after the Graph readback. The resource block denied access before that point. Final restoration took approximately 5 minutes and 7 seconds from recording its recovery cutoff. These are observations from one isolated tenant, not a platform propagation or recovery guarantee. A successful token response does not prove when a token was minted. Ten offline signed synthetic JWT validation assertions passed for the containment API. The V2 orchestrator and both APIs were exercised in the live test. The packaged independent checker is a companion implementation of the separately exercised inline diagnostic, not yet independently execution tested.

## Architecture takeaway

A successful administrative change is not the same as verified enforcement. Resource containment, identity containment, independent checks and controlled recovery should be treated as distinct measurable outcomes. In a production implementation, consider scoped permissions and approved identity ownership, appropriate policy distribution, monitored retry and escalation, resilient audit logging, signing key rotation, protected secrets, concurrency controls and explicit service recovery criteria. This file backed loopback prototype is deliberately not a production enforcement mechanism.

For Microsoft documentation, see [application roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps), [access token claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference), and [application disabled error 7000112](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/app-integration/error-code-aadsts7000112-application-is-disabled).
