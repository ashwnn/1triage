@description('Azure region for the Logic App and API connection.')
param location string

@description('Name of the consumption Logic App playbook.')
param logicAppName string

@description('Name of the Log Analytics workspace that hosts Microsoft Sentinel. The workspace must be in this resource group.')
param workspaceName string

@description('Full HTTPS URL for the Sentinel ingest endpoint, normally https://<host>/v1/ingest/sentinel.')
param triageIngestUrl string

@description('Bearer token expected by 1triage for Sentinel ingest. Pass from a secure deployment parameter or Key Vault reference.')
@secure()
param triageBearerToken string

@description('Tags applied to deployed resources.')
param tags object = {}

var workflowDefinition = loadJsonContent('../../playbooks/sentinel-to-1triage.workflow.json')
var managedApiId = subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
var sentinelResponderRoleId = '3e150937-b8fe-4cfb-8069-0eaf05ecd056'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource sentinelConnection 'Microsoft.Web/connections@2016-06-01' = {
  name: '${logicAppName}-azuresentinel'
  location: location
  tags: tags
  properties: {
    displayName: '${logicAppName}-azuresentinel'
    parameterValueType: 'Alternative'
    customParameterValues: {}
    api: {
      id: managedApiId
    }
  }
}

resource workflow 'Microsoft.Logic/workflows@2019-05-01' = {
  name: logicAppName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    state: 'Enabled'
    definition: workflowDefinition
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            connectionId: sentinelConnection.id
            connectionName: sentinelConnection.name
            id: managedApiId
            connectionProperties: {
              authentication: {
                type: 'ManagedServiceIdentity'
              }
            }
          }
        }
      }
      triageBearerToken: {
        value: triageBearerToken
      }
      triageIngestUrl: {
        value: triageIngestUrl
      }
      sentinelWorkspace: {
        value: workspaceName
      }
    }
  }
  dependsOn: [
    sentinelConnection
  ]
}

resource sentinelResponderAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspace.id, workflow.id, sentinelResponderRoleId)
  scope: workspace
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', sentinelResponderRoleId)
    principalId: workflow.identity.principalId
    principalType: 'ServicePrincipal'
    description: 'Allows the 1triage Sentinel playbook managed identity to read incidents and write incident notes/status updates.'
  }
}

output workflowId string = workflow.id
output workflowName string = workflow.name
output principalId string = workflow.identity.principalId
output connectionId string = sentinelConnection.id
