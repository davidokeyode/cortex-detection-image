@description('Globally unique registry name.')
param name string

@description('Registry region.')
param location string

@description('Project ownership and purpose tags.')
param tags object

@description('Registry-wide anonymous access, enabled only after publication checks.')
param anonymousPullEnabled bool

resource registry 'Microsoft.ContainerRegistry/registries@2025-04-01' = {
  // checkov:skip=CKV_AZURE_138:Intentional public preview; anonymous reads enabled only after publication checks.
  // checkov:skip=CKV_AZURE_139:Anonymous distribution requires the public endpoint.
  // checkov:skip=CKV_AZURE_166:Prepublication image scanning gates public access; native quarantine is not used.
  name: name
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    adminUserEnabled: false
    anonymousPullEnabled: anonymousPullEnabled
    publicNetworkAccess: 'Enabled'
    networkRuleBypassOptions: 'None'
    policies: {
      exportPolicy: {
        status: 'enabled'
      }
    }
  }
}

output id string = registry.id
output loginServer string = registry.properties.loginServer
