# One Kubernetes manifest for AKS, EKS, GKE and on-premises

The same standard Kubernetes manifest runs the two qualified **offline**
controls on any Linux/amd64 Kubernetes cluster with a functioning agent,
Kubernetes Jobs, and a CNI that enforces standard NetworkPolicy.
After connecting to your cluster, the deployment uses only `curl` to download
the public manifest and `kubectl` to apply the YAML. No GitHub login, Python
setup helper, cloud-provider CLI, node login, Cilium API, or cloud-specific
resource is used by the test deployment. A second, optional manifest adds the
[malware-file test](#optional-malware-file-test-separate-manifest) using the
same two commands.

The Cortex agent must already be installed on the Linux node and healthy.
Use the [tested Cortex profile settings](profiles.md). The two offline controls
use behavioral protection and the installed C01 reporting diagnostic. They do
not validate on-write ELF malware examination; that is the
[separate malware-file manifest](#optional-malware-file-test-separate-manifest).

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

## Optional: malware-file test (separate manifest)

The third qualified action, `vendor-elf-onwrite`, has its own manifest so the
two offline controls stay offline. Applying it is your explicit opt-in to
download Palo Alto's official WildFire ELF test file **inside the test pod**.
The file is written, held for 30 seconds and removed. **It is never executed.**
The sample is not stored in or redistributed by the public image: each run
fetches a fresh sample (with a new SHA-256) directly from
`https://wildfire.paloaltonetworks.com/publicapi/test/elf`.

Requirements, in addition to the general ones above:

- Cortex **Malware > On-write File Examination > ELF files = Enabled**
  (see [profile settings](profiles.md)).
- Test pods can resolve DNS and reach `wildfire.paloaltonetworks.com` on
  TCP 443 directly. Clusters that require an HTTP proxy cannot run this test;
  the downloader deliberately ignores proxies and refuses redirects.

```sh
curl -fLO https://raw.githubusercontent.com/davidokeyode/cortex-detection-image/main/deploy/cortex-malware-test.yaml
date -u '+Test start: %Y-%m-%dT%H:%M:%SZ'
kubectl apply -f cortex-malware-test.yaml
kubectl -n cortex-malware-test wait --for=condition=complete job/vendor-elf-onwrite --timeout=180s
kubectl -n cortex-malware-test logs job/vendor-elf-onwrite
```

The log should include `vendor_fixture_downloaded` (SHA-256 and size),
`vendor_fixture_observed` with `"never_executed": true`, and a `finished`
record with `exit_code: 0`. In Cortex **Cases & Issues > Issues**, using the
same filters as above, find **Local Analysis Malware** on the node and match
its file SHA-256 to the log. If the profile quarantines the file early,
`file_present` may be `false`; if the agent blocks the write, the Job fails with
`write_interrupted`. In either case check Cortex before drawing conclusions.

Clean up:

```sh
kubectl delete -f cortex-malware-test.yaml
```

This manifest creates namespace `cortex-malware-test` with Pod Security
`restricted`, one Job running as UID 10001, and a NetworkPolicy that denies all
ingress and allows egress only to DNS (port 53) and TCP 443 on public IPv4
addresses (private, link-local and shared ranges excepted). Standard
NetworkPolicy cannot filter by hostname, so the fixed URL is enforced by the
downloader: TLS certificate validation, no proxies, no redirects, and a 1 MiB
amd64-ELF-only response limit. See [vendor-elf.md](vendor-elf.md).
EICAR did not trigger a confirmed Linux Cortex issue in the previous lab; it is
not substituted or advertised as a working malware test.

## Portability and security boundaries

- The manifests contain only Kubernetes `Namespace`, `NetworkPolicy`, and
  `Job` resources. They have no provider-specific API objects.
- The network policies require a CNI that enforces Kubernetes
  `networking.k8s.io/v1` NetworkPolicy. If your cluster's CNI does not enforce
  NetworkPolicy, do not run the manifests until network isolation is in place.
- The image is `linux/amd64`. Linux/arm64 is not currently qualified.
- All Jobs use a read-only root filesystem, a 16 MiB memory-backed `/tmp`,
  CPU/memory limits, dropped Linux capabilities, `RuntimeDefault` seccomp,
  no privilege escalation, no host mounts and no service-account token. The
  offline Jobs have no network ingress or egress.
- The web-behavior test requires UID 0 **inside its container**, but drops all
  capabilities and is not privileged. The other tests run as UID 10001; the
  malware-file test refuses to run as UID 0.
- Kubernetes `emptyDir` cannot be mounted `noexec`. The malware-file test
  therefore does not depend on it: the file is written with mode 0600 by a
  non-root, capability-free process, and no code path executes it.
- Kubernetes has no standard per-pod PID-limit field. A per-node PID cap would
  require runtime-specific node configuration and is not asserted by this
  portable manifest. The actions are fixed and bounded, with Job deadlines and
  CPU/memory limits; do not broaden them or grant extra privileges.
- Install and maintain the Cortex agent separately. It needs its normal
  management connectivity; the network policies select only test pods and
  do not alter the host-networked agent.
- An admission controller may enforce stricter organizational policies. Do not
  weaken cluster policy to force deployment; request the approved exception
  from your cluster administrator instead.

The offline manifest pins the issue-qualified preview5 digest; the malware-file
manifest pins the issue-qualified preview6 digest, which removed the `noexec`
scratch requirement so the test runs on standard Kubernetes. Every provider
runs the same images. Future image digests, agent content versions, and
customer policies still require independent issue-level verification.

## Manifest validation

All on 13 December 2026 (details in [validation](validation.md)):

- **Offline manifest, disposable AKS/Cilium lab:** both Jobs completed with exit
  code 0. Their exact containers correlated with module 345 /
  `bioc.linux.webshell_file_access` and module 319 / `c01_report` agent events.
  This run was not separately confirmed in the console.
- **Offline manifest, separate AKS verification cluster:** the operator ran
  the documented Cloud Shell steps and confirmed both expected new issues,
  **Suspicious Process Creation** and **Anti Webshell Protection - 1756707508**.
- **Malware-file manifest, disposable AKS/Cilium lab:** the unmodified file
  was applied with `kubectl apply`. The Job completed with exit code 0. The
  agent recorded modules 337 and 311 for that container with the logged
  SHA-256, and the operator confirmed a new **Local Analysis Malware** issue
  with the matching SHA-256.
- **Preview6 offline regression, original lab:** both offline controls were
  also rerun with the preview6 digest in a separate qualification namespace.
  Each Job completed with exit code 0 and a new container-correlated agent
  event. The operator confirmed both matching new issue observations. This
  qualification did not change the public offline manifest's preview5 pin.

After each lab run, the namespace was deleted and agent health remained
`Health ok`. Previous qualification does not prove that a customer tenant will
create an issue on every run; verify each run in your own console.
