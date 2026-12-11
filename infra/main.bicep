targetScope = 'subscription'

@description('Dedicated resource group for the public test image. Do not reuse unrelated resources.')
param resourceGroupName string = 'rg-cortex-detection-image-uks'

@description('Region for the dedicated registry.')
param location string = 'uksouth'

@minLength(5)
@maxLength(50)
@description('Globally available, lowercase alphanumeric registry name.')
param registryName string = 'dopubliccr'

@description('Enable only after image checks. This exposes every repository in the registry.')
param anonymousPullEnabled bool = false

var tags = {
  project: 'cortex-detection-image'
  purpose: 'public-benign-detection-preview'
}

resource group 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
  tags: tags
}

module registry 'modules/registry.bicep' = {
  name: 'cortex-detection-registry'
  scope: group
  params: {
    name: registryName
    location: location
    tags: tags
    anonymousPullEnabled: anonymousPullEnabled
  }
}

output registryId string = registry.outputs.id
output loginServer string = registry.outputs.loginServer
output registryName string = registryName
output resourceGroupName string = group.name
