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

This requires a clean committed Git tree and uses ACR Tasks to publish preview
and commit tags. The registry is initially authenticated-read-only. Do not enable
public reads until the exact final image has passed unit/smoke checks, secret
inspection, and dependency vulnerability review.

After those checks, enable anonymous pulls on the dedicated registry, then use a
fresh credential-free client to fetch the actual image manifest **and blobs**.
Compare digests and run a harmless smoke test against the immutable digest.
The manual `Verify anonymous publication` workflow takes that digest, checks the
CLI and acknowledgement refusal, and functionally exercises all three actions in
separate restricted containers. Its successful result verifies execution, not
Cortex detections. Remove rejected and intermediate images before enabling public
reads, and lock the final release and commit tags against overwriting.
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

ACR Tasks can build the image but its command steps mount the Docker socket.
The scenario preflight correctly refuses that environment. Functional checks use
restricted, mount-free disposable containers on an ephemeral GitHub-hosted runner;
do not remove the socket guard to make an ACR command step pass.

[anonymous]: https://learn.microsoft.com/en-us/azure/container-registry/anonymous-pull-access
