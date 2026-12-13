# Run all three tests once on AKS

The supported quickstart is **download the repository, then run the setup helper**.
It applies the [Kubernetes manifest](../deploy/cortex-tests.json), runs each
preview5 action once in its own pod, prints the results, and stops.
It does not install Cortex, change protection profiles, or create an AKS cluster.

## Before starting

- Use only a dedicated, disposable **single-node Ubuntu/amd64 AKS lab with
  containerd and Cilium**. Other clusters are deliberately rejected.
- Install Python 3.10+, Git, GitHub CLI (`gh`), Azure CLI (`az`), `kubectl`,
  and `kubelogin`, available on your PATH.
- Sign in with `gh auth login` and `az login`. Select the subscription containing
  your lab. GitHub authentication is needed because this repository is private;
  the container image itself supports anonymous pulls.
- Your identity needs AKS credentials, Kubernetes administration including
  pod exec in the Cortex and Cilium namespaces, and Azure VMSS Run Command on
  the lab node. A workload-only Kubernetes account is insufficient.
- Cortex must already protect the node, with the [tested profile settings](profiles.md),
  particularly **On-write File Examination > ELF files = Enabled**.
  The helper checks `cytool health`, not every protection setting.
- Keep the setup terminal open until it finishes. The opt-in flags acknowledge
  lab testing, downloading the official vendor test ELF **inside the isolated pod**,
  and administrative hardening of the exact test containers.

## Two commands: the existing lab

Run these in PowerShell from a folder that does not already contain
`cortex-detection-image`. No Docker installation or local image build is needed.

**1. Download the private repository, including the manifest and helper:**

```powershell
gh repo clone davidokeyode/cortex-detection-image
```

**2. Deploy and run all three tests once:**

```powershell
python .\cortex-detection-image\deploy\run.py --resource-group rg-cortex-aks-lab-uks --cluster aks-cortex-lab-uks --acknowledge-lab --allow-vendor-download --allow-node-hardening
```

For another supported lab, change the resource group and cluster. If its Cortex
installation is not in `panw`, also supply `--agent-namespace NAME`.
The helper uses a temporary kubeconfig and does not change your active
kubectl context or Azure subscription.

Expect `EXECUTED` for each of:

- `vendor-elf-onwrite` -> **Local Analysis Malware**
- `web-synthetic-credentials` -> **Anti Webshell**
- `agent-report-sanity` -> **Suspicious Process Creation**

The last execution summary is:

```text
ALL_THREE_EXECUTED_ONCE; verify actual issues in Cortex. Execution is not detection.
```

Every invocation uses a new namespace and new pods; there is no automatic loop
and no application retry. If a step fails, the helper exits nonzero and removes
only that run's owned namespace. Review the error before trying again; an earlier
scenario may already have run.

## See the results and clean up

1. Read the JSON output for each run ID, UTC timestamps and vendor file hash.
2. In Cortex **All Issues**, include the run's observation time and select
   **Issue Domain = Security**, **Detection Method = XDR Agent**.
   Match the endpoint, container, time and file hash where applicable.
   A new run can update an existing issue; neither pod completion nor an old
   issue alone proves that this run was detected.
3. The helper prints exact `kubectl logs` and `kubectl delete namespace` commands
   containing the generated namespace. Run them against the same lab context.
   Completed Jobs and their logs expire after one hour; save needed output first.
   The empty namespace and deny-all policy remain until you delete the namespace.
4. Send back the matching issue titles and IDs if you want issue-level
   confirmation recorded. The helper deliberately reports detection as
   **unverified**; it has no Cortex API credentials.

## Why a helper rather than only `kubectl apply`?

The manifest is ordinary Kubernetes JSON, accepted by `kubectl apply -f`.
Its Jobs are intentionally **suspended**. Applying it directly does not run tests.

Kubernetes `emptyDir` alone does not enforce all the scratch mount flags or
the per-container PID limit required by this release. The helper therefore:

1. Creates a unique namespace, deny-all policy and three suspended, digest-pinned Jobs.
2. Starts the containers behind a closed gate, with no service-account token,
   host mounts/namespaces, capabilities or privileged workloads.
3. Uses **Azure VMSS Run Command as administrator** to set only those exact
   containers' PID limits to 64 and remount their 16 MiB tmpfs scratch
   `noexec,nosuid,nodev`. It checks node, pod UID, container ID and cgroup identity.
   This is administrative setup, not a container-escape test. No persistent
   kubelet, cluster networking or Cortex setting is changed.
4. Verifies the pinned image, read-only root, seccomp, no-new-privileges,
   0.5 CPU / 128 MiB / 64 PID limits and Cilium's realized deny-all policy.
5. Resolves the vendor's current public IPv4 address and temporarily allows
   **only the vendor pod** TCP 443 to that `/32`, with hostname pinning and normal
   TLS verification. The sample is written, never executed.
6. Runs each scenario once, removes the vendor network exception when its
   bounded Job completes, and leaves completed pods for inspection.

Do not unsuspend the manifest's Jobs or open their gates manually.
Do not grant a privileged test pod or general internet access to simplify setup.
If the helper is interrupted normally, it cleans up. If the workstation is
terminated abruptly, use the printed namespace cleanup command: active Jobs
have a 900-second deadline, but a NetworkPolicy has no automatic TTL.

This adds deployment convenience only. It uses the already qualified preview5
image without rebuilding or modifying its immutable tags. Different Cortex
content/policies still require issue-level verification.

## Workflow validation

On 13 December 2026, the helper completed all three Jobs once on the existing
lab, with zero container restarts, between **09:45:52 and 09:47:08 UTC**.
The temporary vendor exception was removed, leaving only deny-all, and agent
health remained `Health ok`. Each exact runtime container had correlated agent
events: vendor modules 311/337, web module 345, and reporting module 319.
These new runs have **not** received separate console issue confirmation.
The nine offline helper tests passed. An earlier run also verified failure
cleanup; its final policy check was corrected to handle the API omitting empty
ingress/egress arrays, with a regression test added.
