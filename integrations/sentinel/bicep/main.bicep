targetScope = 'resourceGroup'

@description('Azure region for the Sentinel playbook resources. Defaults to the resource group location.')
param location string = resourceGroup().location

@description('Name for the consumption Logic App playbook.')
param logicAppName string = 'la-1triage-sentinel'

@description('Name of the Log Analytics workspace enabled for Microsoft Sentinel. The workspace must be in the target resource group.')
param workspaceName string

@description('Public or private HTTPS base URL for 1triage, without a trailing slash. Example: https://1triage.example.test')
param triageBaseUrl string

@description('Bearer token expected by 1triage for the sentinel source. Do not commit a value; pass with --parameters or a Key Vault reference.')
@secure()
param triageBearerToken string

@description('Tags applied to Logic App resources.')
param tags object = {
  solution: '1triage'
  component: 'sentinel-integration'
}

var triageIngestUrl = '${triageBaseUrl}/v1/ingest/sentinel'

module playbook 'modules/logicapp.bicep' = {
  name: 'sentinel-1triage-playbook'
  params: {
    location: location
    logicAppName: logicAppName
    workspaceName: workspaceName
    triageIngestUrl: triageIngestUrl
    triageBearerToken: triageBearerToken
    tags: tags
  }
}

output logicAppName string = playbook.outputs.workflowName
output logicAppResourceId string = playbook.outputs.workflowId
output managedIdentityPrincipalId string = playbook.outputs.principalId
output sentinelConnectionResourceId string = playbook.outputs.connectionId
output triageIngestUrl string = triageIngestUrl
