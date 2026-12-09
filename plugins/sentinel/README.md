# Microsoft Sentinel plugin artifacts for 1triage

This directory contains a Microsoft Sentinel-native solution/playbook skeleton. The forwarding path is:

```text
Sentinel incident creation
  → automation rule
  → Logic Apps consumption playbook (Microsoft Sentinel incident trigger)
  → POST {base_url}/v1/ingest/sentinel
  → hosted 1triage
  → signed webhooks / Grok Bots
```

The playbook preserves the original incident object with `@triggerBody()` and wraps it in a `1triage.ingest/v1` envelope. The Logic App uses a system-assigned managed identity for the Microsoft Sentinel connection and a deployment-time secure parameter for the hosted 1triage tenant ingestion token.

## Files

| Path | Purpose |
| --- | --- |
| `playbooks/forward-incident/azuredeploy.json` | Standalone deployable Logic Apps playbook ARM template |
| `mainTemplate.json` | Prerelease Content Hub solution package skeleton embedding the playbook as a template spec |
| `createUIDefinition.json` | Content Hub install wizard definition skeleton |
| `automation-rule.example.json` | REST payload example for running the playbook on incident creation |
| `validate.py` | Standard-library structural validator |
| `plugin.yaml` | Machine-readable artifact metadata |

## What is deployable today

`playbooks/forward-incident/azuredeploy.json` is the primary artifact. It includes:

- the recommended Microsoft Sentinel incident creation trigger (`ApiConnectionWebhook`, path `/incident-creation`);
- a Microsoft Sentinel API connection resource;
- a system-assigned managed identity on the Logic App;
- managed-identity authentication metadata for the Sentinel connection;
- a secure ARM parameter `tenantIngestionToken` passed into a secure workflow parameter rather than embedded in the workflow definition;
- a bounded HTTP retry policy;
- secure input/output obfuscation on the HTTP action;
- an HTTP POST to `@concat(parameters('OneTriageBaseUrl'), '/v1/ingest/sentinel')` with `Authorization: Bearer <token>`;
- no hardcoded tenant, subscription, workspace, URL, or token.

Deploy it to a test resource group with Azure CLI, using a secure parameter file or Key Vault reference rather than placing a real token in shell history:

```sh
az deployment group create \
  --resource-group <resource-group> \
  --template-file plugins/sentinel/playbooks/forward-incident/azuredeploy.json \
  --parameters \
      PlaybookName=1triage-forward-incident \
      oneTriageBaseUrl=https://1triage.example.com \
      installationId=sentinel-prod-01 \
  --parameters @secure-parameters.local.json
```

Example `secure-parameters.local.json` (do not commit it):

```json
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "tenantIngestionToken": {
      "value": "<tenant ingestion token>"
    }
  }
}
```

`oneTriageBaseUrl` must be the base URL **without a trailing slash**. The workflow appends `/v1/ingest/sentinel`.

## Required post-deployment steps

Deployment alone does not make incidents flow end to end:

1. Open the deployed Microsoft Sentinel API connection and authorize/verify it as required by the tenant.
2. Grant the Logic App's system-assigned managed identity the least-privilege Microsoft Sentinel role required for the trigger and any future writeback actions, normally scoped to the workspace. In many deployments this is `Microsoft Sentinel Responder`; validate against the exact connector operations used.
3. Grant Microsoft Sentinel permission to run playbooks in the resource group if the tenant has not already done so.
4. Create an automation rule. `automation-rule.example.json` is a REST payload shape using `triggeringLogic.triggersOn = Incidents`, `triggersWhen = Created`, and one `RunPlaybook` action. Replace every `{placeholder}`.
5. Generate a test incident and inspect the Logic Apps run. The HTTP action inputs/outputs should be obfuscated, and the hosted 1triage API should receive a `1triage.ingest/v1` envelope.
6. Tune automation-rule conditions after shadow-mode validation so alert storms do not exceed downstream agent rate limits.

## Package skeleton semantics

`mainTemplate.json` intentionally follows the Microsoft Sentinel Content Hub packaging shape rather than directly collecting secrets at solution-install time:

- it creates a `Microsoft.Resources/templateSpecs` resource and a `templateSpecs/versions` resource;
- the embedded `properties.mainTemplate` is the playbook ARM template with nested ARM expressions escaped for outer-template evaluation;
- it writes a solution metadata resource with `kind: Solution` and `contentSchemaVersion: 3.0.0`;
- `createUIDefinition.json` asks only for the target Log Analytics/Sentinel workspace and explains that the token is supplied later when the playbook template is deployed.

This separation is deliberate: installing a content package should not create a live credential-bearing integration before the administrator chooses deployment parameters.

## Local validation

Run:

```sh
python3 plugins/sentinel/validate.py
```

The validator checks JSON syntax plus structural properties that are easy to get wrong:

- `PlaybookName` exists;
- the tenant token is a `securestring` and has no non-empty default;
- the workflow has a system-assigned managed identity;
- the Sentinel trigger is the incident creation webhook trigger;
- the connection uses `ManagedServiceIdentity` authentication metadata;
- the HTTP action posts the original incident to `/v1/ingest/sentinel` with bearer auth;
- retry and secure-run-history settings exist;
- the nested template-spec ARM expressions are escaped;
- `createUIDefinition.json` outputs map to `mainTemplate.json` parameters;
- no obvious JWT/private-key/cloud-access-key material is embedded.

This validator is intentionally not a substitute for Azure deployment validation, ARM-TTK, the Create UI Definition sandbox, Microsoft Sentinel service validation, or end-to-end testing.

## Building a versioned zip for a packaging rehearsal

A Content Hub submission ultimately uses a versioned zip containing the generated package files. For a local structural rehearsal only:

```sh
cd plugins/sentinel
python3 -m zipfile -c 0.1.0.zip mainTemplate.json createUIDefinition.json
python3 -m zipfile -l 0.1.0.zip
```

Do not treat this hand-built zip as an approved or final Partner Center artifact. The official Microsoft Sentinel V3 packaging tool may regenerate and rearrange these files, and its output should become the source of truth for submission.

## Exactly what remains for Partner Center / Content Hub

The following are **not complete** and must not be represented as complete:

1. **Partner Center enrollment and offer setup**: create the Microsoft Sentinel solution offer, publisher identity, plan, availability, categories, legal links, and marketplace metadata.
2. **Final identifiers**: replace the prerelease `1triage.sentinel-solution-preview` solution id and placeholder support/email/link values with final lowercase Partner Center `publisherId`/`offerId`-consistent values.
3. **Official solution source layout**: author or migrate the content into the Microsoft Sentinel solution `Data/` layout expected by the V3 packaging tool, including `SolutionMetadata.json` and release notes.
4. **Official packaging**: run the current V3 package creation tool and use its generated `mainTemplate.json`, `createUIDefinition.json`, and versioned zip as the submission artifact.
5. **ARM-TTK and repository validation**: pass the Microsoft Sentinel local validation suite and ARM-TTK. The only tolerated failure should be Microsoft's documented Sentinel-specific false positive, if still applicable.
6. **Create UI validation**: render `createUIDefinition.json` in the Azure portal Create UI Definition Sandbox and fix portal-specific issues.
7. **Azure deployment validation**: deploy the generated package and playbook into a dedicated test subscription/resource group/workspace; resolve actual ARM schema or connector errors that static validation cannot catch.
8. **End-to-end Sentinel validation**: authorize connections, assign managed identity roles, attach the automation rule, create incidents, verify ingestion, verify failure behavior, and confirm tokens/incident details are not exposed in run history beyond the intended obfuscation model.
9. **Branding and content review**: final logo, screenshots, documentation links, support process, release notes, versioning, and text review using the exact current Microsoft checklist.
10. **Version discipline**: ensure the zip filename, solution metadata version, template version, release notes, and Partner Center version are consistent and monotonic.
11. **Preview and certification**: publish to a private preview audience, collect validation evidence, submit for Microsoft review, respond to certification feedback, and only then publish publicly.

## Security notes

- The token is not in this repository and is never a template output.
- Use Key Vault references or tightly permissioned local parameter files for deployment secrets.
- Although the workflow parameter is `securestring` and the HTTP action obfuscates inputs/outputs, administrators should validate run-history visibility in their own tenant. Azure documentation notes that `Authorization` headers are hidden by default, but tenant-specific diagnostics and downstream logging must also be reviewed.
- Incident content is attacker-controlled data. The playbook forwards it as JSON data only; it does not evaluate instructions contained in incident fields.
- The playbook is fail-visible: failed HTTP delivery causes a failed Logic Apps run after the bounded retry policy, allowing operational alerting rather than silent loss.

## Vendor references

- Package a SIEM solution for Microsoft Sentinel: <https://learn.microsoft.com/en-us/azure/sentinel/isv/package-siem-solutions-overview>
- Create playbooks for Microsoft Sentinel solutions: <https://learn.microsoft.com/en-us/azure/sentinel/isv/sentinel-playbook-creation>
- Microsoft Sentinel playbook triggers and actions: <https://learn.microsoft.com/en-us/azure/sentinel/automation/playbook-triggers-actions>
- Logic Apps workflow parameters and secure parameters: <https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-azure-resource-manager-templates-overview>
- Automation rules resource format: <https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/automationrules>
