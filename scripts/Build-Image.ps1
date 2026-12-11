#Requires -Version 7.2
[CmdletBinding()]
param(
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+$')]
    [string]$Version = '0.1.0-preview.1'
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
$public = & az acr show --name $state.registryName --subscription $state.subscriptionId --query anonymousPullEnabled --output tsv
if ($LASTEXITCODE -ne 0) { throw 'Could not verify registry access.' }
if ($public -ne 'false') { throw 'Initial publication requires anonymous pulls disabled until checks pass.' }
& az acr build --registry $state.registryName --subscription $state.subscriptionId `
    --image "cortex-detection-image:$Version" --image "cortex-detection-image:sha-$revision" `
    --platform linux/amd64 --build-arg "REVISION=$revision" --file (Join-Path $root 'Dockerfile') $root
if ($LASTEXITCODE -ne 0) { throw 'ACR build failed; no successful publication is asserted.' }
Write-Host 'Build completed. Image scanning and genuine anonymous-pull verification remain required.'
