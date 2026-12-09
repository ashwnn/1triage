#!/usr/bin/env python3
"""Validate the Sentinel plugin ARM/package artifacts without external dependencies.

This is a structural validator, not a replacement for Azure deployment validation,
ARM-TTK, the Create UI Definition sandbox, or Microsoft Partner Center checks.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MAIN_TEMPLATE = os.path.join(HERE, "mainTemplate.json")
CREATE_UI = os.path.join(HERE, "createUIDefinition.json")
PLAYBOOK = os.path.join(HERE, "playbooks", "forward-incident", "azuredeploy.json")
AUTOMATION_RULE = os.path.join(HERE, "automation-rule.example.json")

ARM_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
PLAYBOOK_CONTENT_ID = "1triage-forward-incident"


def fail(errors, message):
    errors.append(message)


def load_json(path, errors):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        fail(errors, os.path.basename(path) + ": invalid JSON: " + str(exc))
        return None


def resource_types(template):
    return [str(resource.get("type", "")).lower() for resource in template.get("resources", []) if isinstance(resource, dict)]


def find_resources(template, resource_type):
    wanted = resource_type.lower()
    return [
        resource
        for resource in template.get("resources", [])
        if isinstance(resource, dict) and str(resource.get("type", "")).lower() == wanted
    ]


def unescape_inner(value):
    """Undo ARM's leading-[ escape used inside templateSpec mainTemplate objects."""
    if isinstance(value, dict):
        return {key: unescape_inner(item) for key, item in value.items()}
    if isinstance(value, list):
        return [unescape_inner(item) for item in value]
    if isinstance(value, str) and value.startswith("[[") and value.endswith("]"):
        return value[1:]
    return value


def walk_strings(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from walk_strings(key)
            yield from walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_strings(item)
    elif isinstance(value, str):
        yield value


def validate_no_embedded_secret_material(document, label, errors):
    jwt_pattern = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
    aws_pattern = re.compile(r"AKIA[0-9A-Z]{16}")
    for text in walk_strings(document):
        if jwt_pattern.search(text) or aws_pattern.search(text) or "BEGIN PRIVATE KEY" in text:
            fail(errors, label + ": contains material that looks like an embedded secret")
            return


def validate_http_action(workflow, label, errors):
    definition = workflow.get("properties", {}).get("definition", {})
    actions = definition.get("actions", {})
    http_actions = [
        (name, action)
        for name, action in actions.items()
        if isinstance(action, dict) and action.get("type") == "Http"
    ]
    if len(http_actions) != 1:
        fail(errors, label + ": expected exactly one Logic Apps Http action")
        return
    name, action = http_actions[0]
    inputs = action.get("inputs", {})

    if inputs.get("method") != "POST":
        fail(errors, label + ": Http action " + name + " must use POST")
    uri = str(inputs.get("uri", ""))
    if "OneTriageBaseUrl" not in uri or "/v1/ingest/sentinel" not in uri:
        fail(errors, label + ": Http action URI must combine OneTriageBaseUrl with /v1/ingest/sentinel")

    headers = inputs.get("headers", {})
    authorization = str(headers.get("Authorization", ""))
    if "Bearer" not in authorization or "TenantIngestionToken" not in authorization:
        fail(errors, label + ": Http action must build Authorization from the secure TenantIngestionToken workflow parameter")

    body = inputs.get("body", {})
    if body.get("schema") != "1triage.ingest/v1":
        fail(errors, label + ": ingestion body schema must be 1triage.ingest/v1")
    if body.get("siem") != "sentinel":
        fail(errors, label + ": ingestion body siem must be sentinel")
    if body.get("payload", {}).get("incident") != "@triggerBody()":
        fail(errors, label + ": ingestion body must preserve the original incident using @triggerBody()")
    plugin = body.get("plugin", {})
    if plugin.get("name") != "1triage-sentinel" or plugin.get("kind") != "solution-package":
        fail(errors, label + ": ingestion body missing expected plugin metadata")
    if "installation_id" not in body:
        fail(errors, label + ": ingestion body missing installation_id field")

    retry = inputs.get("retryPolicy", {})
    if retry.get("type") not in ("exponential", "fixed") or not isinstance(retry.get("count"), int):
        fail(errors, label + ": Http action must declare a bounded retryPolicy")
    elif retry["count"] > 3:
        fail(errors, label + ": Http action retry count should stay small (<= 3)")

    secure = action.get("runtimeConfiguration", {}).get("secureData", {}).get("properties", [])
    if "inputs" not in secure or "outputs" not in secure:
        fail(errors, label + ": Http action should obfuscate inputs and outputs in run history")


def validate_playbook(template, label, errors):
    if template.get("$schema") != ARM_SCHEMA:
        fail(errors, label + ": unexpected ARM deployment template schema")
    if not isinstance(template.get("resources"), list) or not template["resources"]:
        fail(errors, label + ": resources must be a non-empty array")
        return

    parameters = template.get("parameters", {})
    for required in ("PlaybookName", "oneTriageBaseUrl", "tenantIngestionToken", "installationId"):
        if required not in parameters:
            fail(errors, label + ": missing ARM parameter " + required)
    token_param = parameters.get("tenantIngestionToken", {})
    if str(token_param.get("type", "")).lower() != "securestring":
        fail(errors, label + ": tenantIngestionToken must be a securestring")
    if token_param.get("defaultValue"):
        fail(errors, label + ": tenantIngestionToken must not have a non-empty default value")

    metadata = template.get("metadata", {})
    for key in ("title", "description", "postDeployment", "lastUpdateTime", "support", "author"):
        if key not in metadata:
            fail(errors, label + ": missing playbook metadata key " + key)

    variables = template.get("variables", {})
    connection_variable = variables.get("AzureSentinelConnectionName", "")
    if "parameters('PlaybookName')" not in connection_variable:
        fail(errors, label + ": AzureSentinelConnectionName must be derived from PlaybookName")

    connections = find_resources(template, "Microsoft.Web/connections")
    if len(connections) != 1:
        fail(errors, label + ": expected one Microsoft.Web/connections resource")
    else:
        connection = connections[0]
        api_id = str(connection.get("properties", {}).get("api", {}).get("id", "")).lower()
        if "managedapis/azuresentinel" not in api_id:
            fail(errors, label + ": connection resource must reference the azuresentinel managed API")
        if connection.get("properties", {}).get("parameterValueType") != "Alternative":
            fail(errors, label + ": Sentinel connection should use parameterValueType Alternative per Microsoft guidance")

    workflows = find_resources(template, "Microsoft.Logic/workflows")
    if len(workflows) != 1:
        fail(errors, label + ": expected one Microsoft.Logic/workflows resource")
        return
    workflow = workflows[0]

    if workflow.get("identity", {}).get("type") != "SystemAssigned":
        fail(errors, label + ": workflow must use a system-assigned managed identity")
    tags = workflow.get("tags", {})
    if tags.get("hidden-SentinelTemplateName") != PLAYBOOK_CONTENT_ID:
        fail(errors, label + ": workflow hidden-SentinelTemplateName mismatch")
    if "hidden-SentinelTemplateVersion" not in tags:
        fail(errors, label + ": workflow missing hidden-SentinelTemplateVersion tag")

    depends_on = " ".join(str(item) for item in workflow.get("dependsOn", []))
    if "Microsoft.Web/connections" not in depends_on:
        fail(errors, label + ": workflow must depend on the Sentinel API connection")

    properties = workflow.get("properties", {})
    definition = properties.get("definition", {})
    definition_parameters = definition.get("parameters", {})
    workflow_token = definition_parameters.get("TenantIngestionToken", {})
    if str(workflow_token.get("type", "")).lower() != "securestring":
        fail(errors, label + ": workflow-level TenantIngestionToken must be securestring")
    if workflow_token.get("defaultValue") != "":
        fail(errors, label + ": workflow-level TenantIngestionToken must use an empty defaultValue")

    resource_parameters = properties.get("parameters", {})
    token_value = resource_parameters.get("TenantIngestionToken", {}).get("value")
    if token_value != "[parameters('tenantIngestionToken')]":
        fail(errors, label + ": secure token must be passed through resource properties.parameters, not embedded in the definition")

    triggers = definition.get("triggers", {})
    incident_triggers = [
        trigger
        for trigger in triggers.values()
        if isinstance(trigger, dict)
        and trigger.get("type") == "ApiConnectionWebhook"
        and trigger.get("inputs", {}).get("path") == "/incident-creation"
    ]
    if len(incident_triggers) != 1:
        fail(errors, label + ": expected one Microsoft Sentinel incident creation ApiConnectionWebhook trigger")
    else:
        connection_name = incident_triggers[0].get("inputs", {}).get("host", {}).get("connection", {}).get("name", "")
        if "azuresentinel" not in connection_name or "$connections" not in connection_name:
            fail(errors, label + ": incident trigger must use the azuresentinel connection parameter")

    connections_value = resource_parameters.get("$connections", {}).get("value", {})
    sentinel_connection = connections_value.get("azuresentinel", {})
    auth_type = sentinel_connection.get("connectionProperties", {}).get("authentication", {}).get("type")
    if auth_type != "ManagedServiceIdentity":
        fail(errors, label + ": azuresentinel connectionProperties must use ManagedServiceIdentity")

    validate_http_action(workflow, label, errors)

    outputs = json.dumps(template.get("outputs", {}), sort_keys=True)
    if "tenantIngestionToken" in outputs or "TenantIngestionToken" in outputs:
        fail(errors, label + ": template outputs must not expose the ingestion token")


def validate_main_template(template, errors):
    label = "mainTemplate.json"
    if template.get("$schema") != ARM_SCHEMA:
        fail(errors, label + ": unexpected ARM deployment template schema")
    parameters = template.get("parameters", {})
    for required in ("location", "workspace-location", "workspace"):
        if required not in parameters:
            fail(errors, label + ": missing packaging parameter " + required)

    types = resource_types(template)
    if "microsoft.resources/templatespecs" not in types:
        fail(errors, label + ": missing Microsoft.Resources/templateSpecs resource")
    versions = find_resources(template, "Microsoft.Resources/templateSpecs/versions")
    if len(versions) != 1:
        fail(errors, label + ": expected one templateSpecs/versions resource for the playbook")
    else:
        inner = versions[0].get("properties", {}).get("mainTemplate")
        if not isinstance(inner, dict):
            fail(errors, label + ": templateSpecs/versions missing object properties.mainTemplate")
        else:
            workflow_name = ""
            for resource in inner.get("resources", []):
                if resource.get("type") == "Microsoft.Logic/workflows":
                    workflow_name = str(resource.get("name", ""))
            if not workflow_name.startswith("[["):
                fail(errors, label + ": nested ARM expressions in the templateSpec must be escaped with a leading double bracket")
            validate_playbook(unescape_inner(inner), "mainTemplate.json embedded playbook", errors)

    metadata_resources = find_resources(template, "Microsoft.OperationalInsights/workspaces/providers/metadata")
    if len(metadata_resources) != 1:
        fail(errors, label + ": expected one solution metadata resource")
    else:
        metadata = metadata_resources[0].get("properties", {})
        if metadata.get("kind") != "Solution":
            fail(errors, label + ": solution metadata kind must be Solution")
        if metadata.get("contentSchemaVersion") != "3.0.0":
            fail(errors, label + ": solution contentSchemaVersion must be 3.0.0")
        criteria = metadata.get("dependencies", {}).get("criteria", [])
        if not any(item.get("kind") == "Playbook" for item in criteria if isinstance(item, dict)):
            fail(errors, label + ": solution metadata dependencies must include the Playbook content")


def validate_create_ui(document, main_template, errors):
    label = "createUIDefinition.json"
    if document.get("handler") != "Microsoft.Azure.CreateUIDef":
        fail(errors, label + ": handler must be Microsoft.Azure.CreateUIDef")
    if document.get("version") != "0.1.2-preview":
        fail(errors, label + ": version must be 0.1.2-preview")
    parameters = document.get("parameters", {})
    outputs = parameters.get("outputs", {})
    for key in ("workspace", "workspace-location", "location"):
        if key not in outputs:
            fail(errors, label + ": missing output " + key)
    main_parameters = main_template.get("parameters", {}) if isinstance(main_template, dict) else {}
    for key in outputs:
        if key not in main_parameters:
            fail(errors, label + ": output " + key + " does not map to a mainTemplate parameter")

    basics = parameters.get("basics", [])
    if not any(item.get("name") == "workspace" and item.get("type") == "Microsoft.Common.DropDown" for item in basics if isinstance(item, dict)):
        fail(errors, label + ": basics must contain a workspace DropDown")
    if "tenantIngestionToken" in outputs or "oneTriageBaseUrl" in outputs:
        fail(errors, label + ": solution install UI must not collect playbook runtime secrets or URL parameters")


def validate_automation_rule(document, errors):
    label = "automation-rule.example.json"
    properties = document.get("properties", {})
    logic = properties.get("triggeringLogic", {})
    if logic.get("triggersOn") != "Incidents" or logic.get("triggersWhen") != "Created":
        fail(errors, label + ": example must trigger when incidents are created")
    actions = properties.get("actions", [])
    if len(actions) != 1 or actions[0].get("actionType") != "RunPlaybook":
        fail(errors, label + ": example must contain one RunPlaybook action")
    else:
        resource_id = actions[0].get("actionConfiguration", {}).get("logicAppResourceId", "")
        if "{subscriptionId}" not in resource_id or "Microsoft.Logic/workflows" not in resource_id:
            fail(errors, label + ": logicAppResourceId should remain a documented placeholder")


def main():
    errors = []
    documents = {}
    for path in (MAIN_TEMPLATE, CREATE_UI, PLAYBOOK, AUTOMATION_RULE):
        documents[path] = load_json(path, errors)

    main_template = documents.get(MAIN_TEMPLATE)
    create_ui = documents.get(CREATE_UI)
    playbook = documents.get(PLAYBOOK)
    automation_rule = documents.get(AUTOMATION_RULE)

    for path, document in documents.items():
        if document is not None:
            validate_no_embedded_secret_material(document, os.path.basename(path), errors)

    if isinstance(playbook, dict):
        validate_playbook(playbook, "playbooks/forward-incident/azuredeploy.json", errors)
    if isinstance(main_template, dict):
        validate_main_template(main_template, errors)
    if isinstance(create_ui, dict) and isinstance(main_template, dict):
        validate_create_ui(create_ui, main_template, errors)
    if isinstance(automation_rule, dict):
        validate_automation_rule(automation_rule, errors)

    if errors:
        for error in errors:
            print("ERROR: " + error, file=sys.stderr)
        print("Sentinel plugin validation failed: " + str(len(errors)) + " error(s)", file=sys.stderr)
        return 1

    print("Sentinel plugin validation passed")
    print("Validated: JSON syntax, playbook trigger/action shape, managed identity, secure parameter handling, templateSpec nesting, createUI outputs, automation-rule example")
    print("Not validated: Azure deployment, ARM-TTK, Create UI sandbox rendering, Microsoft Sentinel service behavior, Partner Center publication")
    return 0


if __name__ == "__main__":
    sys.exit(main())
