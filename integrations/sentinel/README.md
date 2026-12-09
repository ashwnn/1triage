# Microsoft Sentinel integration

This package deploys a Microsoft Sentinel playbook that forwards newly created incidents to:

```http
POST /v1/ingest/sentinel
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

It also includes a concrete write-back helper for incident comments, labels, and optional status changes.

## Contents

| Path | Purpose |
| --- | --- |
| `bicep/main.bicep` | Resource-group deployment entry point |
| `bicep/modules/logicapp.bicep` | Consumption Logic App, Sentinel API connection, and workspace role assignment |
| `bicep/main.parameters.example.json` | Example parameters using a Key Vault reference for the token |
| `playbooks/sentinel-to-1triage.workflow.json` | Logic Apps workflow definition loaded by Bicep; can also be inspected or adapted directly |
| `scripts/sentinel_writeback.py` | Idempotent Sentinel incident write-back helper |
| `scripts/requirements.txt` | Python dependency for Entra token acquisition |
| `writeback-notes.md` | REST shapes, RBAC, and validation notes for write-back |

## Assumptions

- Consumption Logic Apps, not Standard.
- Microsoft Sentinel is enabled on a Log Analytics workspace in the same resource group targeted by the deployment.
- The deploying identity can create Logic Apps, API connections, and role assignments on the workspace.
- 1triage is reachable from Azure Logic Apps over HTTPS. Private endpoints require an appropriate network path; consumption Logic Apps cannot use arbitrary VNet-only addresses without additional integration.
- Inbound authentication to 1triage is a bearer token.

## Deploy

1. Create a high-entropy ingest token in your secret store. Do not paste a real token into this repository.
2. Copy the example parameters and adjust names:

   ```bash
   cp integrations/sentinel/bicep/main.parameters.example.json /tmp/1triage-sentinel.parameters.json
   ```

   The example uses a Key Vault reference. If you are testing without Key Vault, replace the `triageBearerToken` object with:

   ```json
   {"value": "REPLACE_WITH_INGEST_BEARER_TOKEN"}
   ```

   Delete that temporary file after deployment.

3. Deploy:

   ```bash
   az deployment group create \
     --resource-group <sentinel-resource-group> \
     --template-file integrations/sentinel/bicep/main.bicep \
     --parameters @/tmp/1triage-sentinel.parameters.json
   ```

4. In Microsoft Sentinel, create or edit an automation rule:
   - Trigger: **When incident is created**
   - Conditions: narrow to the analytics rules or severities you want scored
   - Action: **Run playbook** → `la-1triage-sentinel` (or your chosen name)

5. Validate 1triage health before enabling broad automation:

   ```bash
   curl -fsS https://1triage.example.test/healthz
   curl -fsS https://1triage.example.test/readyz
   ```

## Payload sent to 1triage

The workflow emits `1triage.ingest/v1` with stable incident correlation fields and the original incident under `raw`:

```json
{
  "schema": "1triage.ingest/v1",
  "source": "sentinel",
  "external_id": "<sentinel-incident-name>",
  "occurred_at": "<incident-created-time>",
  "title": "<incident-title>",
  "severity": "high",
  "status": "New",
  "url": "https://portal.azure.com/#resource/subscriptions/...",
  "entities": {},
  "raw": {"properties": {"title": "..."}},
  "metadata": {
    "integration": "sentinel-logic-app",
    "workspace": "<workspace>"
  }
}
```

Entity extraction is intentionally left to the 1triage Sentinel adapter because Sentinel represents accounts, hosts, IPs, files, and cloud resources as typed entity objects whose shape varies by connector and API version.

## Write-back

`writeback-notes.md` documents the underlying REST calls. To run the helper directly:

```bash
python3 -m venv /tmp/1triage-sentinel-venv
/tmp/1triage-sentinel-venv/bin/pip install -r integrations/sentinel/scripts/requirements.txt

az login   # or run where DefaultAzureCredential can use a managed identity

/tmp/1triage-sentinel-venv/bin/python \
  integrations/sentinel/scripts/sentinel_writeback.py \
  --input writeback.json
```

Useful options:

```bash
# Preview the deterministic comment without calling Azure
python3 integrations/sentinel/scripts/sentinel_writeback.py --input writeback.json --dry-run

# Add labels and move escalated New incidents to Active
python3 integrations/sentinel/scripts/sentinel_writeback.py \
  --input writeback.json --update-incident --set-active-on-escalate
```

Closing incidents is deliberately not default. `--close-benign-verdicts` exists for mature deployments after shadow-mode precision has been measured.

The write-back helper requires `siem.incident_resource_id` or `subscription_id`, `resource_group`, `workspace_name`, and `incident_id` in the `1triage.writeback/v1` envelope. It uses deterministic comment IDs derived from the 1triage case and verdict so a retried write does not duplicate comments.

## Validation notes

- The workflow was authored for the Microsoft Sentinel **incident creation** connector trigger (`/incident-creation`). Trigger display names and dynamic content differ across connector generations; confirm that the automation rule can see the playbook and inspect one run before broad rollout.
- The Bicep uses the managed identity form of the V1 Sentinel connection (`parameterValueType: Alternative` plus `connectionProperties.authentication.type: ManagedServiceIdentity`). If your tenant does not support that form for the connector version currently deployed, authorize the `azuresentinel` connection manually in the portal and grant the interactive identity Sentinel Responder-equivalent permissions.
- The SecurityInsights write-back helper defaults to `api-version=2025-09-01`. Use `--api-version` if your tenant or cloud (for example a sovereign cloud) exposes a different version.
- Azure API resource paths are the commercial cloud (`management.azure.com`). Sovereign clouds require changing `ARM_ROOT` and `ARM_SCOPE` in `scripts/sentinel_writeback.py`.
- Test with one low-risk analytics rule first. Keep 1triage in shadow mode until precision and write-back formatting are acceptable.
