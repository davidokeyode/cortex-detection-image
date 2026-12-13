# One Kubernetes manifest for AKS, EKS, GKE and on-premises

The same standard Kubernetes manifest runs the two qualified **offline**
controls on any Linux/amd64 Kubernetes cluster with a functioning agent,
Kubernetes Jobs, and a CNI that enforces standard NetworkPolicy.
After connecting to your cluster, the deployment uses only `curl` to download
the public manifest and `kubectl` to apply the YAML. No GitHub login, Python
setup helper, cloud-provider CLI, node login, Cilium API, or cloud-specific
resource is used by the test deployment.

The Cortex agent must already be installed on the Linux node and healthy.
Use the [tested Cortex profile settings](profiles.md). The two offline controls
use behavioral protection and the installed C01 reporting diagnostic. They do
not validate on-write ELF malware examination; that is a separate test below.

## Run the two offline controls

Configure Kubernetes credentials for your cluster as usual. This step differs
by provider; the test deployment command does not:

- AKS: sign in with `az` and select the context.
- EKS: authenticate with `aws` and select the context.
- GKE: authenticate with `gcloud` and select the context.
- On-premises: point `kubectl` at the supplied kubeconfig.

For an IP-restricted API server, your current client's outbound address must
be permitted. A Cloud Shell session can use a different address from your
workstation. Preserve existing access rules; do not open the API to all IPs.

Check that `kubectl` is pointed at the intended **disposable, Cortex-protected**
lab. Then use the same commands everywhere.

**1. Download the manifest** (no GitHub authentication required):

```sh
curl -fLO https://raw.githubusercontent.com/davidokeyode/cortex-detection-image/main/deploy/cortex-tests.yaml
```

**2. Apply the manifest:**

```sh
date -u '+Test start: %Y-%m-%dT%H:%M:%SZ'
kubectl apply -f cortex-tests.yaml
```

The pinned, public ACR image can be pulled from any of these Kubernetes
environments. It is pulled by Kubernetes; Docker or a local build is not needed.
The manifest creates a dedicated namespace, default-deny network policy, and
two one-shot Jobs. No external test-file download is performed. The two
actions are:

| Job | Expected Cortex issue | What it tests |
| --- | --- | --- |
| `web-synthetic-credentials` | Anti Webshell | A loopback-only web-server child reads only locked synthetic account data in the image. |
| `agent-report-sanity` | Suspicious Process Creation | A benign ELF invokes the installed built-in C01 reporting diagnostic. This is not a malware verdict. |

These are execution controls, not guaranteed alert delivery. Check the Job
status and correlate the actual issue independently in Cortex.

## View results and clean up

```sh
kubectl -n cortex-detection-tests wait --for=condition=complete job --all --timeout=180s
kubectl -n cortex-detection-tests get jobs,pods
kubectl -n cortex-detection-tests logs job/web-synthetic-credentials
kubectl -n cortex-detection-tests logs job/agent-report-sanity
```

Expect both Jobs to show `1/1` completions and both pods to show `Completed`.
The runner logs should contain a `finished` record with `exit_code: 0`.
These establish execution, **not** that Cortex created an issue.
The per-run `detection_status: unverified` is intentional: the runner cannot
query your Cortex tenant.

If the wait times out or a Job fails, inspect the logs and
`kubectl -n cortex-detection-tests get events --sort-by=.metadata.creationTimestamp`.
Do not treat a failure as proof of a detection or weaken isolation to bypass it.

In Cortex **Cases & Issues > Issues**, select:

- **Observation Time:** include the test run
- **Issue Domain:** Security
- **Detection Method:** XDR Agent
- **Asset Names:** the protected Kubernetes node

Find **Anti Webshell** and **Suspicious Process Creation**; verify their asset
and observation times against the Job logs. A prior issue is not proof of a
new detection.

Delete the exact resources created by the manifest:

```sh
kubectl delete -f cortex-tests.yaml
```

The manifest uses a fixed namespace. Delete it before applying the same
manifest again. Completed Job logs expire after one hour. Retain the namespace
only while you need to inspect pod logs.

## Why malware-file testing is not part of this offline manifest

The third qualified action, `vendor-elf-onwrite`, writes Palo Alto's official
WildFire ELF test file and never executes it. That vendor endpoint supplies a
fresh sample, so the existing action requires downloading it. The official
instructions describe downloading the file for WildFire verification, but I
could not find an explicit licence allowing redistribution of the sample.
Therefore **it is not embedded in or redistributed by the public image**, and
is not included in this no-download manifest. EICAR did not trigger a
confirmed Linux Cortex issue in the previous lab; it is not substituted or
advertised as a working malware test.

If Palo Alto explicitly grants redistribution rights, an offline bundled
fixture can be evaluated as a separate image release. Until then, the
vendor-ELF action remains an optional, explicitly consented test requiring
external vendor access and the isolation procedure in [vendor-elf.md](vendor-elf.md).
The other two controls need no outbound access from their test pods.

## Portability and security boundaries

- The manifest contains only Kubernetes `Namespace`, `NetworkPolicy`, and
  `Job` resources. It has no provider-specific API objects.
- The default-deny policy requires a CNI that enforces Kubernetes
  `networking.k8s.io/v1` NetworkPolicy. If your cluster's CNI does not enforce
  NetworkPolicy, do not run the manifest until network isolation is in place.
- The image is `linux/amd64`. Linux/arm64 is not currently qualified.
- Both Jobs use a read-only root filesystem, a 16 MiB memory-backed `/tmp`,
  CPU/memory limits, dropped Linux capabilities, `RuntimeDefault` seccomp,
  no privilege escalation, no host mounts, no service-account token, and no
  network ingress or egress.
- The web-behavior test requires UID 0 **inside its container**, but drops all
  capabilities and is not privileged. The other test runs as UID 10001.
- Kubernetes has no standard per-pod PID-limit field. A per-node PID cap would
  require runtime-specific node configuration and is not asserted by this
  portable manifest. The actions are fixed and bounded, with Job deadlines and
  CPU/memory limits; do not broaden them or grant extra privileges.
- Install and maintain the Cortex agent separately. It needs its normal
  management connectivity; the default-deny policy selects only test pods and
  does not alter the host-networked agent.
- An admission controller may enforce stricter organizational policies. Do not
  weaken cluster policy to force deployment; request the approved exception
  from your cluster administrator instead.

The exact preview5 digest is pinned so all providers run the same image. Future
image digests, agent content versions, and customer policies still require
independent issue-level verification.

## Manifest validation

The manifest passed Kubernetes API server dry-run validation on the new
verification cluster; no Jobs were created there. On 13 December 2026, the
same manifest was then applied once to the existing disposable AKS/Cilium lab.
Both Jobs completed with exit code 0; their exact containers correlated with
module 345 / `bioc.linux.webshell_file_access` and module 319 / `c01_report`
events. The namespace and deny-all policy were deleted afterward, and agent
health remained `Health ok`. These new runs were **not separately confirmed
in the Cortex console**; previous issue qualification for the image does not
prove that a customer tenant will create an issue on every run.
