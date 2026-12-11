#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [guid]$SubscriptionId,
    [ValidatePattern('^[a-z0-9]{5,44}$')]
    [string]$RegistryPrefix = 'dopubliccr',
    [switch]$Deploy
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$statePath = Join-Path $root '.azure\registry.json'
$resourceGroup = 'rg-cortex-detection-image-uks'

function Invoke-AzJson {
    param([string[]]$Arguments)
    $result = & az @Arguments --subscription $SubscriptionId --only-show-errors --output json
    if ($LASTEXITCODE -ne 0) { throw "Azure CLI failed: az $($Arguments -join ' ')" }
    return ($result | ConvertFrom-Json)
}

if (Test-Path -LiteralPath $statePath) {
    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    if ($state.subscriptionId -ne $SubscriptionId.ToString()) { throw 'Deployment state belongs to another subscription.' }
    $live = Invoke-AzJson @('acr', 'show', '--name', $state.registryName)
    if ($live.id -ne $state.registryId -or $live.tags.project -ne 'cortex-detection-image') {
        throw 'Registry ownership/state mismatch.'
    }
    Write-Output $state
    return
}

$exists = Invoke-AzJson @('group', 'exists', '--name', $resourceGroup)
if ($exists) { throw "Resource group $resourceGroup already exists without project state. Review before adopting it." }

$registryName = $RegistryPrefix
$available = $false
for ($attempt = 0; $attempt -lt 5; $attempt++) {
    $check = Invoke-AzJson @('acr', 'check-name', '--name', $registryName)
    if ($check.nameAvailable) { $available = $true; break }
    $registryName = $RegistryPrefix + ([guid]::NewGuid().ToString('N').Substring(0, 6))
}
if (-not $available) { throw 'No available registry name found in five checks.' }

$arguments = @(
    'deployment', 'sub', $(if ($Deploy) { 'create' } else { 'what-if' }),
    '--name', 'cortex-detection-image',
    '--location', 'uksouth',
    '--template-file', (Join-Path $root 'infra\main.bicep'),
    '--parameters', "registryName=$registryName", "resourceGroupName=$resourceGroup",
    'location=uksouth', 'anonymousPullEnabled=false'
)
if (-not $Deploy) {
    & az @arguments --subscription $SubscriptionId --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Azure what-if failed.' }
    return
}

$deployment = Invoke-AzJson $arguments
$outputs = $deployment.properties.outputs
$state = [ordered]@{
    subscriptionId = $SubscriptionId.ToString()
    resourceGroup = $outputs.resourceGroupName.value
    registryName = $outputs.registryName.value
    registryId = $outputs.registryId.value
    loginServer = $outputs.loginServer.value
}
New-Item -ItemType Directory -Path (Split-Path $statePath) -Force | Out-Null
$state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding utf8
Write-Output $state
