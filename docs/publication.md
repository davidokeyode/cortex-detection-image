# Private source, public image

Create the personal GitHub repository with private visibility **before** pushing
any content. Verify authenticated ownership, remote commit, and private visibility.
Never upload a parent workspace or tenant-generated agent packages.

## Registry

The infrastructure creates only a dedicated resource group and ACR Standard in
UK South. Standard is the lowest documented tier for [anonymous pulls][anonymous].
The admin account is disabled. Writes require Entra authorization.

Run PowerShell 7 with Azure CLI authenticated to the intended subscription:

```powershell
.\scripts\Deploy-Registry.ps1 -SubscriptionId '<subscription-id>'
# Review what-if: only the dedicated group and registry may be added.
.\scripts\Deploy-Registry.ps1 -SubscriptionId '<subscription-id>' -Deploy
```

The first command is preview-only. The second creates resources and writes ignored
deployment state under `.azure`. A collision adds a checked six-character suffix
to `dopubliccr`; the actual login server comes from Azure. The script refuses to
adopt an existing resource group without state.

Costs include the Standard registry, builds, storage, and outbound transfers.
No AKS, VM, permanent identity, or private endpoint is provisioned.

## Build and release

```powershell
.\scripts\Build-Image.ps1
```

This requires a clean committed Git tree and refuses existing release/commit
tags. The version argument is also recorded in the OCI image label. Use a new
version and source commit for each release; never replace a published preview.

The multi-step ACR task builds locally on its ephemeral worker, runs unit tests,
checks all seven scenarios in restricted child containers, and scans the exact
local image with pinned Trivy. High/critical vulnerabilities and secret findings
are separate failing gates. Only then does the task push preview and commit tags.
No candidate image is pushed before these gates, so an already-public registry
can stay available without exposing an unchecked candidate or interrupting the
previous release. The initially provisioned registry still starts with anonymous
reads disabled.

The PowerShell wrapper waits for the server-side task result with `--no-logs`.
This avoids Windows Azure CLI encoding failures on scanner tables; it does not
skip tests, scans, or waiting. Full logs remain attached to the printed ACR run ID.

After those checks, enable anonymous pulls on the dedicated registry, then use a
fresh credential-free client to fetch the actual image manifest **and blobs**.
Compare digests and run a harmless smoke test against the immutable digest.
The manual `Verify anonymous publication` workflow takes that digest, checks the
CLI and acknowledgement refusal, and functionally exercises all seven actions in
separate restricted containers. Its successful result verifies execution, not
Cortex detections. Remove rejected and intermediate images before enabling public
reads, and lock the final release and commit tags against overwriting. Preserve
previous accepted releases. Run the verification workflow at the source revision
matching the image when rechecking an older release.
Do not treat an authenticated pull, manifest-only request, or configuration flag
as sufficient evidence. Do not clear the user's normal Docker credentials.

Anonymous access applies to **every repository in the registry**. Never mix private
images or Cortex agent packages into it. Keep GitHub private.

The three scoped IaC scan exceptions are intentional: public networking and
anonymous pulls implement distribution; a prepublication scan/review gate replaces
native image quarantine. Scanner passes for other properties are not independent
proof that a subscription-level service is enabled.

If cloud builds are unavailable for the subscription, report the failure and agree
on an isolated builder. Do not silently provision a VM or enable admin credentials.

ACR command steps mount the Docker socket. Never execute scenarios directly in
those steps: the Docker CLI step starts separate restricted child containers
without passing through any mounts or the socket. The same check script runs on
ephemeral GitHub-hosted runners. Never remove the scenario's socket guard.

[anonymous]: https://learn.microsoft.com/en-us/azure/container-registry/anonymous-pull-access
