# 1triage SIEM plugins

This directory contains first-class, SIEM-side artifacts for forwarding alerts, incidents, detections, and events into a hosted 1triage deployment.

**A “plugin” here does not mean one invented universal plugin binary or one fake packaging format.** Each subdirectory uses the extension mechanism native to that SIEM:

| SIEM | Native mechanism used here | Artifact form |
| --- | --- | --- |
| Wazuh | Custom integration script configured in `ossec.conf` | `custom-1triage` Python script, config example, installer, test |
| Microsoft Sentinel | Logic Apps playbook exported as ARM, deployable as part of a solution package | ARM templates, `createUIDefinition.json`, validation script, automation-rule example |
| Elastic Security | Kibana Webhook / Webhook-Case-Management connectors created through the Kibana API | Installer, connector definitions, rule-action and writeback examples |
| Splunk / Enterprise Security | Installable app with a custom alert action / adaptive-response-style action | `TA-1triage` app tree, Python alert action, app packaging script, test |
| OpenSearch Security Analytics | Notifications webhook channel plus detector trigger action template | API examples and installer |
| Graylog | HTTP notification on event definitions | API payload examples |

## Hosted flow

```text
┌─────────────────────────────┐
│ SIEM-native plugin/app/     │
│ playbook/connector          │
└──────────────┬──────────────┘
               │ POST {base_url}/v1/ingest/{siem}
               │ Authorization: Bearer <tenant ingestion token>
               ▼
┌─────────────────────────────┐
│ Hosted 1triage ingestion API │
│ normalise → enrich → decide │
│ → policy → outbox           │
└──────────────┬──────────────┘
               │ signed webhooks / Grok Bot routine webhooks
               ▼
┌─────────────────────────────┐
│ Always-on investigation     │
│ agent or downstream system  │
└──────────────┬──────────────┘
               │ verdict callback
               ▼
       SIEM writeback where supported
```

These artifacts implement only the left edge of the diagram. They do not contain the decision engine, enrichment providers, agent prompts, or Grok Bot logic.

## Common ingestion contract

Unless a SIEM forces otherwise, scripts send:

```http
POST {base_url}/v1/ingest/{siem}
Authorization: Bearer <tenant ingestion token>
Content-Type: application/json
```

with a JSON envelope similar to:

```json
{
  "schema": "1triage.ingest/v1",
  "siem": "wazuh",
  "sent_at": "2026-01-01T00:00:00Z",
  "installation_id": "customer-supplied-or-generated-id",
  "plugin": {
    "name": "1triage-wazuh",
    "version": "0.1.0",
    "kind": "integration-script"
  },
  "payload": {
    "original": "SIEM-specific alert, incident, detection, or event JSON"
  },
  "transport": {
    "mechanism": "native mechanism-specific detail"
  }
}
```

The `payload` object intentionally preserves the original SIEM JSON whenever possible. The hosted service performs source-specific normalisation centrally, so thin SIEM-side artifacts do not need brittle field mappings or model logic.

## Security and secrets model

- No artifact in this tree contains a tenant token, webhook secret, API key, or customer URL.
- Values are supplied at installation or deployment time through environment variables, deployment parameters, SIEM secret stores, or connector configuration.
- Scripts must not print bearer tokens or write them to SIEM logs.
- SIEM-side scripts use bounded timeouts and small retry budgets so a 1triage outage does not hang the SIEM.
- Alert content is attacker-controlled data. It is forwarded as data only; these artifacts do not interpret instructions embedded in alerts.
- TLS certificate verification is enabled by default. Do not disable it outside a controlled test environment.

## Layout

```text
plugins/
  plugin.schema.json      # metadata contract for per-SIEM plugin.yaml files
  wazuh/                  # custom integration script and installer
  sentinel/               # ARM/createUIDefinition solution skeleton and playbook export
  elastic/                # Kibana connector installer and examples
  splunk/TA-1triage/      # installable Splunk app source
  opensearch/             # notification channel and detector action examples
  graylog/                # HTTP notification/event-definition examples
```

Each `plugin.yaml` is metadata, not a second executable plugin format. `plugin.schema.json` documents its required fields: name, SIEM, version, native kind, install method, endpoint, writeback support, artifacts, requirements, and documentation references.

## Validation performed in this tree

The artifacts are designed to be validated locally without contacting a SIEM:

- Python syntax: `python3 -m py_compile` on Python scripts and tests.
- JSON syntax: parse every `.json` file with a strict JSON parser.
- Sentinel ARM shape: `plugins/sentinel/validate.py` checks structural requirements beyond basic JSON syntax.
- Splunk alert-action behavior: `plugins/splunk/TA-1triage/bin/test_triage_alert.py` uses isolated fake payload/network functions.
- Wazuh script behavior: `plugins/wazuh/test_custom_1triage.py` exercises argument parsing, malformed input handling, and network submission through a stubbed opener.

These checks do not replace installation in a test SIEM. Vendor certification, marketplace approval, and product-version compatibility still require environment-specific validation.

## Status and limitations

- Sentinel Content Hub/Partner Center publication is **not complete** here. The files provide a plausible package skeleton and playbook template; partner onboarding, gallery metadata, versioning, preview/private offer approval, and Microsoft validation remain manual/vendor-specific steps.
- Elastic rule action attachment is environment-specific. The installer creates connectors; attaching the connector to selected detection rules is documented and exemplified but not blindly automated.
- Splunk ES adaptive response uses the same common action model as custom alert actions, but actual adaptive-response registration and UI behavior should be tested in the target Splunk/ES versions.
- Graylog and OpenSearch artifacts are configuration/install examples because those products do not require a conventional installable plugin for this forwarding path.
