#Requires -Version 7.2
[CmdletBinding()]
param(
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+$')]
    [string]$Version = '0.1.0-preview.2'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$statePath = Join-Path $root '.azure\registry.json'
if (-not (Test-Path -LiteralPath $statePath)) { throw 'Deploy the dedicated registry first.' }
$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$revision = & git -C $root rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $revision -notmatch '^[0-9a-f]{40}$') { throw 'A committed Git revision is required.' }
$dirty = & git -C $root status --porcelain
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Commit reviewed source before publishing the build.' }
$repositories = & az acr repository list --name $state.registryName --subscription $state.subscriptionId --output json
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect existing registry repositories.' }
if ('cortex-detection-image' -in ($repositories | ConvertFrom-Json)) {
    $tags = & az acr repository show-tags --name $state.registryName --subscription $state.subscriptionId `
        --repository cortex-detection-image --output json
    if ($LASTEXITCODE -ne 0) { throw 'Could not inspect existing image tags.' }
    $existing = $tags | ConvertFrom-Json
    if ($Version -in $existing -or "sha-$revision" -in $existing) {
        throw 'A release or commit tag already exists. Use a new version and committed revision; never overwrite a release.'
    }
}
# Wait for server-side success without streaming Unicode scanner tables through Windows Azure CLI.
& az acr run --registry $state.registryName --subscription $state.subscriptionId `
    --file scripts/publish-task.yaml --platform linux/amd64 --no-logs `
    --set "version=$Version" --set "revision=$revision" `
    --query '{runId:runId,status:status,outputImages:outputImages}' --output json $root
if ($LASTEXITCODE -ne 0) {
    throw 'ACR command failed. Inspect the remote run status and logs before retrying; never overwrite an existing release.'
}
Write-Host 'Build, isolated functional checks and scans passed before push. Verify anonymous pull, save evidence, and lock the new tags.'
