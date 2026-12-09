# Microsoft Sentinel write-back notes

This integration writes back two kinds of information:

1. **Incident annotations** — comments and labels recording the 1triage action, model answers, and optional agent verdict.
2. **Optional workflow updates** — moving an escalated incident to `Active`, or closing a benign verdict only when explicitly enabled.

The helper implementation is `scripts/sentinel_writeback.py`. It consumes `integrations/common/writeback-envelope.schema.json` and uses a Microsoft Entra bearer token obtained through `DefaultAzureCredential`.

## Required correlation fields

The write-back envelope must contain either `siem.incident_resource_id`:

```json
{
  "siem": {
    "incident_resource_id": "/subscriptions/<subscription-id>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace>/providers/Microsoft.SecurityInsights/incidents/<incident-id>"
  }
}
```

or the individual fields:

```json
{
  "siem": {
    "subscription_id": "<subscription-id>",
    "resource_group": "<resource-group>",
    "workspace_name": "<log-analytics-workspace>",
    "incident_id": "<incident-id>"
  }
}
```

## Azure RBAC

The identity performing write-back needs **Microsoft Sentinel Responder** (`3e150937-b8fe-4cfb-8069-0eaf05ecd056`) on the Sentinel workspace or a custom role allowing at least:

- `Microsoft.SecurityInsights/incidents/read`
- `Microsoft.SecurityInsights/incidents/write`
- `Microsoft.SecurityInsights/incidents/comments/write`

The Bicep deployment assigns Sentinel Responder to the playbook's system-assigned managed identity at workspace scope.

## API calls used

Validated against the Microsoft SecurityInsights REST API reference for `api-version=2025-09-01`:

```http
GET https://management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.OperationalInsights/workspaces/{workspaceName}/providers/Microsoft.SecurityInsights/incidents/{incidentId}?api-version=2025-09-01
Authorization: Bearer <entra-access-token>
```

```http
PUT https://management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.OperationalInsights/workspaces/{workspaceName}/providers/Microsoft.SecurityInsights/incidents/{incidentId}/comments/{commentId}?api-version=2025-09-01
Authorization: Bearer <entra-access-token>
Content-Type: application/json

{
  "properties": {
    "message": "**1triage decision**\n\n- Action: `annotate`"
  }
}
```

Incident label/status updates use:

```http
PUT https://management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.OperationalInsights/workspaces/{workspaceName}/providers/Microsoft.SecurityInsights/incidents/{incidentId}?api-version=2025-09-01
Authorization: Bearer <entra-access-token>
Content-Type: application/json

{
  "etag": "<current-etag>",
  "properties": {
    "title": "<existing-title>",
    "severity": "<existing-severity>",
    "status": "Active",
    "labels": [
      {"labelName": "1triage"},
      {"labelName": "1triage-escalate"}
    ]
  }
}
```

The helper GETs the incident first and preserves existing required properties. It never closes incidents unless `--close-benign-verdicts` is explicitly supplied.

## Validation notes

- Microsoft has multiple SecurityInsights API versions in use. `2025-09-01` is the default in the helper; override with `--api-version` after checking your tenant's available API version.
- The Logic Apps Sentinel connector trigger name and managed-identity connection shape are version-sensitive. The deployment uses the widely recognized trigger name `When_Azure_Sentinel_incident_creation_rule_was_triggered` and a V1 consumption connection with `parameterValueType = Alternative` plus `ManagedServiceIdentity` in `$connections`.
- The incident object shape differs slightly between incident creation and incident update triggers. This playbook uses the creation trigger. Fields not present in a particular tenant remain available under `raw` only if the connector emitted them.
- Test label behavior in a non-production workspace. Some tenants or automation policies may treat labels as user-owned metadata.
