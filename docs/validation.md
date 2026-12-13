# Verification status and AKS checklist

**Both public manifests produced operator-confirmed Cortex issues with their
exact pinned digests:** the offline manifest (preview5) and the malware-file
manifest (preview6). All three actions were also retested with the exact
preview6 digest on the original lab, with operator-confirmed issues.
Unit tests, cloud builds, image scans, and anonymous pulls establish different
properties, not agent efficacy.

## Preview6: portable malware-file manifest

Preview6 changes only the vendor test's containment: the runner refuses UID 0
for this action instead of requiring a `noexec` scratch mount, which Kubernetes
`emptyDir` cannot provide. Exact digest:

```text
dopubliccr.azurecr.io/cortex-detection-image@sha256:e0ec5295702cf5bbc99c0a93e265142d7a4aef5d35d0d56ca497336c2ac11a6c
```

Image source: `3cff927e05df1ebdc6d7b7817aaa55a581ba5ca6`. ACR build `dbk`
passed 21 Linux unit tests, the offline functional checks, the vendor checks
(UID 0 refused; non-root writer with exec-capable scratch and no egress fails
visibly), experimental-file exclusion, and the High/Critical vulnerability and
secret-scan gates. An anonymous registry request returned this digest, and the
version and image-source tags are locked.

### Publication records

- ACR run `dbk` completed with status `Succeeded` at
  **2026-12-13T13:43:12.313738+00:00**. Its output records identify the digest
  above for both `0.1.0-preview.6` and
  `sha-3cff927e05df1ebdc6d7b7817aaa55a581ba5ca6`.
- [Source CI run 49118612015](https://github.com/davidokeyode/cortex-detection-image/actions/runs/49118612015)
  passed for commit `d14c723409a01272c9db05c70e42aae0c0886b18`.
- [Anonymous publication run 49118635507](https://github.com/davidokeyode/cortex-detection-image/actions/runs/49118635507)
  passed for the same source checkout. A fresh GitHub runner with an empty
  Docker credential directory pulled the exact preview6 digest, inspected
  the image-source revision and version labels, and passed the image's
  functional checks. This workflow verified the published image; it did not
  build a replacement image.
- A registry metadata check confirmed the version tag still resolves to that
  digest, with `writeEnabled=false` and `deleteEnabled=false`.

### Malware-file detection

On **13 December 2026 at 13:51 UTC**, the unmodified
[`deploy/cortex-malware-test.yaml`](../deploy/cortex-malware-test.yaml) was
applied with plain `kubectl apply` to the disposable AKS/Cilium lab: no gates,
address pinning or host aliases. Pod Security `restricted` admitted the pod,
which ran as UID 10001. Cilium's realized policy for that pod allowed no
ingress and only TCP 443 and DNS (TCP/UDP 53) egress.

- The Job completed with exit code 0 after about 30 seconds of test runtime. It
  downloaded a fresh
  8,608-byte official test file, wrote it, observed it present, removed it and
  never executed it.
- The agent recorded modules 337 and 311 at 13:51:38 UTC for that exact
  container, both with the logged SHA-256 and `blocked=false`.
- Agent 9.3.0.220/content 2540-44631 and the selected applied profile were
  unchanged before and after. Deleting the manifest removed the namespace, and
  agent health remained `Health ok`.
- The operator confirmed a new **Local Analysis Malware** issue whose file
  SHA-256 matched the log. The issue ID is retained in private evidence.

### All-three-action qualification

The two offline controls were subsequently rerun on the original lab with
preview6. The offline manifest's resources were used with only the image
digest and namespace changed for this qualification. The public offline
manifest remains pinned to preview5; its deployment behavior is unchanged.

| UTC, 13 December 2026 | Scenario | Correlated agent evidence | Console result |
| --- | --- | --- | --- |
| 13:51:38 | `vendor-elf-onwrite` | Modules 337 and 311; both matched the downloaded file's SHA-256 and runtime container | Local Analysis Malware confirmed by operator |
| 14:09:16 | `web-synthetic-credentials` | Module 345, `bioc.linux.webshell_file_access`; matched runtime container | Anti Webshell Protection confirmed by operator |
| 14:10:13 | `agent-report-sanity` | Module 319, `c01_report`; matched runtime container | Suspicious Process Creation confirmed by operator |

Each Job completed with exit code 0 and its pod's `imageID` matched the
preview6 digest. Events were absent from the corresponding pre-run snapshots,
attributed to the new containers, and had `blocked=false`. The operator
confirmed the two new offline observations by their node and observation times
and supplied a distinct issue ID for each. Private evidence retains the
container IDs, run IDs, full timestamps, sample hash, and issue mappings; no
tenant identifiers are published here. Console confirmation was supplied by
the operator, not independently queried through the Cortex API.

Agent 9.3.0.220/content 2540-44631 and the selected profiles remained unchanged
during the offline retest. Its owned namespace was deleted and agent health
remained `Health ok`. These preview6 tests used only the original lab, leaving
the separate verification cluster for the operator's manual malware test.

## Offline manifest on a second cluster

The operator ran the public offline manifest
([`deploy/cortex-tests.yaml`](../deploy/cortex-tests.yaml), preview5 digest)
from Azure Cloud Shell on a separate, newly created AKS verification cluster
with the same Cortex policy. Following the documented steps, the console showed
both expected new issues for that cluster's node: **Suspicious Process
Creation** (Medium) and **Anti Webshell Protection - 1756707508** (High). This
is screenshot confirmation; no agent-database correlation was performed for
that run. The malware-file manifest was not part of that run.

## Preview5: real file-examination evidence

An explicitly approved write-only download of Palo Alto's official WildFire ELF
test file produced two fresh container-correlated security events at
**07:59:47 UTC on 13 December 2026**. The operator confirmed a matching
**Local Analysis Malware** issue. The issue ID is retained in private evidence.
Agent 9.3.0.220/content 2540-44631 and the applied profile were unchanged.

The 8,608-byte amd64 ELF was written with mode 0600 in verified
noexec/nosuid/nodev scratch and never executed. Modules 311 and 337 produced
events; module 337 included YARA rule `elf.elf_generic_trojan_9`. Both had
`blocked=false`, and both reports had successful cloud acknowledgements. The
file remained present during observation and was removed by the test.
Two events are not claimed as two console issues.

The initial FQDN network-policy attempt failed before download because the
cluster's Cilium L7 proxy is disabled. The retry used a verified vendor IPv4
address, hostname pinning, normal TLS certificate validation and a temporary
pod-selected `/32` TCP-443 NetworkPolicy. The exception was removed immediately
after the request. No protection or cluster-wide networking setting was changed.

Preview5 contains the additional consent-gated downloader rather than
redistributing the sample. The exact published digest was subsequently tested:

```text
dopubliccr.azurecr.io/cortex-detection-image@sha256:7ca3e68249716b7c5bf364fae2f89be2d29f284fa1abb3a9ceb8c3f5ea9ce6b0
```

Image source: `2492e4077bc3d50a86cfc4621653ee031ba12f12`.
Agent/content and selected applied profile stayed unchanged. Each action ran
in a fresh restricted container, with actual container and image attribution.

| UTC, 13 December 2026 | Scenario | New issue confirmed by operator |
| --- | --- | --- |
| 08:39:26 | `vendor-elf-onwrite` | Local Analysis Malware |
| 08:40:47 | `web-synthetic-credentials` | Anti Webshell Protection |
| 08:41:21 | `agent-report-sanity` | Suspicious Process Creation |

The vendor sample had a new hash and reproduced both examination events.
All four local events had `blocked=false` and cloud acknowledgements. The
operator supplied a distinct matching issue ID for each action; private evidence
retains those mappings. This is operator confirmation, not an API lookup.

ACR build `dbj` passed 21 Linux unit tests, the offline functional checks,
vendor-consent/no-egress-failure checks, experimental-file exclusion, and the
High/Critical vulnerability and secret-scan gates. A fresh GitHub-hosted runner
verified anonymous uncached pull and the same functional checks. The version
and image-source tags are locked. Source documentation records the later
qualification without rebuilding the immutable image.

## Additional live experiments, not release claims

All used deny-all networking, dropped capabilities, no host namespace or mounts,
verified noexec scratch, 64 PIDs, 128 MiB memory and a 0.5-CPU limit. No protection
profile change was made.

- A fixed shell connected only to its own pod IP instead of loopback: completed,
  no new correlated event.
- A real web-server child attempted to enter container PID 1's namespaces:
  Linux denied the call, no new correlated Cortex event. It could not reach host
  namespaces and is not an escape success.
- The real `unshadow` utility read only verified locked synthetic accounts,
  directly and through a real lighttpd CGI chain: both completed, no new
  correlated event. No real credentials were accessed or logged.
- A glibc lighttpd process loaded an original fixed library which performed
  `getpid`, then `execve` of `/usr/bin/touch` with one fixed empty scratch-file
  target, from anonymous executable memory: completed, no new correlated event.
  The first attempt used a stdout marker that lighttpd did not preserve; a
  corrected scratch-file marker established actual execution. No arbitrary
  payload, vulnerable service, privilege escalation or host change was used.
- An explicitly approved original-source XMRig build ran a genuine embedded
  offline GhostRider benchmark for **8.12 seconds**, one worker, no external pool
  or wallet, and no huge pages/MSR/device access. Output established hashing
  progress (480 hashes at the last periodic update). It generated **module 311
  file-analysis evidence**, not a Cryptominers Protection event. It therefore
  does not qualify that dedicated module. An earlier `--stress` attempt failed
  to establish offline hashing; upstream documents that mode requires internet.
  Deny-all was never relaxed for either miner attempt.

The temporary glibc/miner experiment images and all seven owned test namespaces
were removed. Agent health remained `Health ok` and the node Ready. The cluster
itself remains running. No dedicated credential-gathering, cryptominer, escape
or exploit-module positive test is claimed or added to the released image.

## Preview4 release boundary

Preview4 contains only `web-synthetic-credentials` and `agent-report-sanity`.
The seven non-triggering candidates, their fixtures and tests
are preserved on a separate archived experimental branch, not in the new image.
See the [experiment register](https://github.com/davidokeyode/cortex-detection-image/blob/main/experiments/README.md)
and the [tested profile configuration](profiles.md).

Preview4 was subsequently qualified from the exact published digest:

```text
dopubliccr.azurecr.io/cortex-detection-image@sha256:b21341a5ea19fc364293b62b81bc8f33dec18692633ec9b6d72a79689770bfc1
```

Image source commit: `fe1b1ad62880a9252c05f43eea82483072764cc0`.
The agent remained 9.3.0.220 but content had updated to **2540-44631**.
Both contained actions completed with fresh runtime-container-correlated events:

| UTC, 13 December 2026 | Scenario | Rule | Result |
| --- | --- | --- | --- |
| 06:30:42 | `web-synthetic-credentials` | `bioc.linux.webshell_file_access` | Anti Webshell Protection issue confirmed by the operator |
| 06:31:17 | `agent-report-sanity` | `c01_report` | Suspicious Process Creation issue confirmed by the operator |

Both events had `blocked=false` and cloud acknowledgements with HTTP 200.
After an explicit check of these new timestamps, the operator confirmed both
new issues and supplied two issue IDs. The IDs are retained outside the image;
their individual mapping to scenarios was not supplied and is not inferred.
This is operator confirmation, not an independent API lookup or new screenshot.

ACR build `dbe` passed 17 Linux unit tests, two restricted functional actions,
retired-ID rejection, experimental-file exclusion, High/Critical vulnerability
and secret-scan gates. A fresh GitHub-hosted runner passed anonymous uncached
pull and the same functional checks. Version and commit tags were locked.
The dedicated test namespace was removed; the node and agent remained healthy,
and no protection setting was changed. The repository's later
documentation records this qualification without rebuilding the locked digest.

Build success and report delivery are not substitutes for issue confirmation.
Any further release or content/profile change requires fresh qualification.

## Historical AKS qualification observations

The isolated Standard Linux agent lab used agent **9.3.0.220**, content
**2540-44615**, a healthy user-mode Sensor2, and a lab-only L1 policy with the
tested behavioral responses set to Report.
General EDR collection remained disabled. No custom rule, hash block, live
malware, host escape, or policy change was used to force these results.

| Control | Observed result |
| --- | --- |
| Web-server child reading verified synthetic `/etc/shadow` | `webshell_sensitive_file_access`, rule `bioc.linux.webshell_file_access`, module 345, `blocked=false`; successful cloud security-event reporting confirmed in agent logs. |
| Benign ELF using the installed C01 sanity basename | `SHELL_RULES-C01 Report Sanity`, rule `c01_report`, module 319, `blocked=false`; container attribution present. |
| Original seven preview scenarios | Actions completed, but no local security events observed. The original ELF was examined with an Unknown result, not a malware verdict. |
| Exact EICAR marker written, held, and removed without execution | No local security event observed. The cause was not established; do not attribute it to disabled on-write examination. Not qualified as a working Linux malware test. |

### File-examination configuration correction

The operator supplied profile screenshots confirming these selections:

| Setting | Screenshot-confirmed configuration |
| --- | --- |
| Local File Threat Examination | Enabled |
| Local File Threat: Terminate Malicious Processes | Use Default (Enabled) |
| Local File Threat: Quarantine Malicious Files | Use Default (Enabled) |
| On-write File Examination: ELF files | Enabled |
| ELF Execution Examination | Report |
| Unknown ELF action / cloud upload / grayware | Run Local Analysis / Enabled / Disabled (inherited defaults) |

Earlier statements that local PHP and on-write ELF examination were disabled or
outside the L1 scope were unsupported assumptions and are withdrawn. The
screenshots establish profile configuration, not an independently verified
historical endpoint-policy snapshot. Do not infer that the settings changed
between tests.

With these modules enabled and applied, `webshell-file` and `elf-write` are
relevant file-examination candidates/controls. Their completion without an issue
does not prove inspection or a malicious verdict: the PHP is inert and the ELF
is benign. The successful Anti Webshell behavioral control remains separate
evidence, not validation of Local File Threat Examination. The earlier ELF
execution run did show examination with an Unknown local result.

This is not a wholly report-only profile. Local File Threat Examination retains
enabled remediation defaults, and the [on-write ELF documentation][profile]
describes quarantine when a malicious file is detected. ELF Execution's Report
setting does not override other modules. EICAR is not an ELF file; enabling ELF
on-write inspection alone does not establish support for that test marker.

The two controls were subsequently repeated successfully from
`0.1.0-preview.3`, digest
`sha256:3f256309c267b5b1a3a8178cf9c2d45b9e954ddcb9858bc85c41fefc8705e49d`.
Both produced new security events with matching runtime container IDs, and both
reports received HTTP 200 with an explicit successful cloud-report log.
Preserve run IDs, event IDs, timestamps, image digest and pod/container identities
outside the public source/image. A server HTTP 200 and
successful report log are delivery evidence, **not proof that an issue appears
in the console**. Extended EDR upload was separately skipped because EDR was
disabled; do not confuse that with security-event reporting.

The operator then supplied console screenshots showing four XDR Agent issues
on the protected lab node:

| Displayed observation time, 12 December 2026 | Issue title | Severity | Run |
| --- | --- | --- | --- |
| 16:15:49 | Suspicious Process Creation | Medium | Qualification sanity control |
| 16:30:35 | Anti Webshell Protection - 1756707508 | High | Qualification web-credential control |
| 16:40:38 | Anti Webshell Protection - 1756707508 | High | Published-image web-credential control |
| 16:42:09 | Suspicious Process Creation | Medium | Published-image sanity control |

The displayed times match the corresponding agent UTC timestamps to the second.
This is screenshot confirmation by node, time and title, not an API lookup or a
tenant issue-ID match; individual issue IDs were not supplied. The console's
Malware category does not establish a malicious-file verdict. No blocking or
container-escape detection is inferred. Screenshots and raw tenant evidence remain
outside the source repository and image.

For the positive controls, start with Report and the same enabled behavioral
modules. Check the installed sanity rule before relying on that diagnostic.
Content changes, policy exclusions, cloud filtering and deduplication can affect
new runs. The runner cannot query Cortex and never marks its own output detected.

## Final retest: 13 December 2026 UTC

All nine catalog scenarios were repeated from the unchanged, locked preview3
digest above. The exact EICAR write/hold/remove control was repeated separately.
Each disposable Job passed identity, digest, containment and enforced network
checks before its execution gate opened.

Unlike the earlier historical assumptions, the current endpoint's applied
profile was read before and after this retest:

- `examineELFs.mode = report` and `settings.onWriteProtection = true`.
- `ltee.mode = enabled`, with `terminateMaliciousProcesses = true` and
  `quarantine = true`.
- Agent 9.3.0.220 and content 2540-44615 remained unchanged; health was OK.
- No protection setting was changed for the retest or CPU observation.

| Repeated control | New evidence |
| --- | --- |
| `web-synthetic-credentials` | New container-correlated `webshell_sensitive_file_access` event at 00:51:40 UTC, `blocked=false`; successful cloud-report acknowledgement and HTTP 200. |
| `agent-report-sanity` | New container-correlated `c01_report` event at 00:52:15 UTC, `blocked=false`; successful cloud-report acknowledgement and HTTP 200. |
| Original seven scenarios, including benign ELF execution/write and inert PHP | All completed; no additional local security events observed through the post-benchmark check. Completion alone does not demonstrate file inspection. |
| EICAR written and held for 60 seconds without execution | Completed; no new local security event observed. It remains unqualified as a positive malware test for this configuration. |

The operator subsequently confirmed **both newer issues are visible** after
widening the Observation Time filter. The screenshots above apply only to the
earlier four issues; the latest pair is confirmed by the operator's response,
not a new screenshot or issue-ID/API lookup. Malware-file classification,
inert-PHP examination, container-escape detection and prevention remain
unvalidated. The post-test quarantine list was empty. The owned retest namespace
was removed; the node and agent remained healthy and the cluster was left running.

### Enabled-only ELF-write CPU observation

The operator chose to leave protection enabled, rather than perform an
enabled/disabled comparison. A separate bounded workload used the same image
digest and containment. Three cycles each contained 45 seconds idle, 60 seconds
writing at 10 files/second, and 45 seconds recovery. Each cycle wrote 600 small
`.elf` files: the image's benign 18,496-byte ELF plus unique inert trailing
markers. Files were never executed and were retained through recovery before
removal. Temporary storage remained below 12 MiB within the 16 MiB noexec tmpfs.

The 8-vCPU node supplied cumulative Kubelet CPU counters for the realtime-agent
pod, whole node, and workload pod. There were 58 poll observations. Counter
timestamps were deduplicated; only intervals wholly within one phase were used,
and averages were weighted by elapsed time:

```text
millicores = 1000 * delta(usageCoreNanoSeconds) / 1e9 / delta(counter timestamp in seconds)
```

| Phase | Agent average | Whole-node average | Agent measured intervals / duration |
| --- | ---: | ---: | --- |
| Idle | 45.91m | 324.48m | 8 / 111 seconds |
| ELF writes | 65.06m | 374.87m | 8 / 121 seconds |
| Recovery | 56.03m | 339.79m | 5 / 81 seconds |

`1000m` is one CPU core. The pooled agent write-minus-idle difference was
**19.15m**, or **0.24 percentage points of this node's 8-vCPU capacity**.
The largest included agent interval average during writes was 170.49m; it is
not an instantaneous peak. Agent working set peaked at 546.04 MiB.

The repetitions were variable, not a consistent causal effect:

| Cycle | Agent idle average | Agent write average | Agent recovery average |
| --- | ---: | ---: | ---: |
| 1 | 45.22m | 42.30m | 30.90m |
| 2 | 34.39m | 103.06m | 87.01m |
| 3 | 55.53m | 46.32m | 45.77m |

Agent logs explicitly recorded `trigger onwrite`, completed local-model scans,
and an Unknown result for **60 distinct benchmark paths**. This is actual
on-write examination evidence, not merely proof that writes occurred, and not a
malicious-file verdict. The retained logs do not establish scans of all 1,800
written files. A cache, sampling or throttling explanation was not established.

**These figures are enabled-state workload observations, not the overhead of
turning on ELF examination.** Other protections and normal node activity
remained active. Unique file hashes do not establish a cold scanner/feature
cache. Cached, coarse Kubelet counters and excluded phase-boundary intervals can
miss short bursts. Small synthetic tmpfs files are not representative of large
ELFs, image builds, production storage or sustained full scanning.

To isolate this setting's impact, a separately approved lab-only comparison
must use matched workloads, verify the effective setting between enabled and
disabled runs, alternate/repeat conditions, and restore protection afterward.
Do not use this observation to recommend disabling protection or to promise a
fixed overhead percentage.

Sanitized retest and CPU reports are retained separately from the public image.
No runtime code was changed or image rebuilt for this retest; preview3's bundled
documentation predates these source-documentation updates. The tested digest,
current source, and external validation reports together form the
validation package.

## Phase 1 evidence

Retain outside the source/image: test output, source commit, image digest,
dependency/secret scan output, SBOM if available, build ID, anonymous-pull result,
registry settings, and evidence of reviewed and approved repository visibility.
Do not commit raw
tenant or authentication responses. The release handover records actual results;
this document does not predeclare them successful.

## Before AKS tests

1. Select a supported AKS version, node OS/kernel, agent version and operation mode
   against the [compatibility matrix][compatibility]. Do not assume the latest AKS
   version or an older minimum agent version is the right choice.
2. Confirm tenant entitlement. The [Kubernetes agent guide][install] documents
   Cloud per Host licensing, per-node allocation, standard agent 7.9+, and
   additional requirements for Cloud Optimized agents.
3. Install the agent separately using the supported, tenant-generated
   DaemonSet/Helm package. Do not publish its credentials or alter the vendor
   package without supported instructions.
4. Confirm health, heartbeat, content updates, effective Linux Malware profile,
   module action, exclusions, and container/node attribution. Record other
   security products that could intercept the same activity.
5. Use a dedicated namespace with no service-account token, no host paths or
   namespaces, no privilege escalation, all capabilities dropped, read-only root,
   bounded temporary storage/resources, and enforced deny-all ingress/egress.
   Loopback within the pod is sufficient. No Service or Ingress is needed.
6. Pin the test image by digest. Schedule only on a verified protected node.

## One scenario per disposable Job

1. **Before:** capture agent/policy/content versions, node identity, namespace,
   pod/container identity, image digest, and the initial Cortex issue baseline.
2. **During:** capture the flushed JSON start record/run ID and UTC timestamp,
   container logs, Kubernetes events, and termination reason.
3. **After:** find the actual Cortex issue/alert, its protection module, causality
   chain and process command lines, node/container attribution, and action.
   Correlate by time, process/container identity, and run ID/log evidence. Do not
   assume the run ID appears automatically in Cortex.
4. Record separately: action attempted, action completed, issue observed, block
   observed, timeout, missing telemetry, or interference by another product.
   Absence of an alert is a non-detection/inconclusive result, not proof of success.
5. Preserve evidence outside the public image and remove only the test Job and
   its namespace-scoped temporary artifacts after evidence collection.

## Interpret the historical additional probes correctly

Except for the first two controls below, these actions belong to archived
experiments and are not available in preview4.

- `web-synthetic-credentials` is a behavioral positive control qualified against
  a real web-server process chain. It requires container UID 0 without capabilities.
  Both the source and response must match the locked fixture. No real secrets or
  arbitrary HTTP request values are accessed.
- `agent-report-sanity` validates a synthetic reporting path, not malicious-file
  classification. The original benign executable is installed under a diagnostic
  basename in the read-only image. No agent rules or policy files are modified.
- `elf-execution` and `elf-write` are benign controls. Correlate their logged hash
  with agent evidence if available. A clean run alone cannot establish that
  scanning occurred; an unknown-file policy block is not a malware verdict.
- `webshell-file` tests arrival of a fixed inert PHP pattern from loopback HTTP.
  The agent may correctly classify it as harmless. No working webshell is used.
- `escape-nsenter` must fail at the OS permission boundary. Record that denial
  separately from any Cortex issue. A changed result or a killed runner requires
  investigation, not an assumption that the agent prevented an escape.
- Do not enable host PID, host mounts, capabilities, privileged mode, or PHP
  execution to force a trigger. If these safe forms do not alert, record that
  limitation and obtain a vendor-supported test procedure.

Use a lab-scoped policy if comparing Report and Block. Never weaken a production
policy. If a benign simulation does not match built-in content, refine it within
the safety boundary or remove it; do not add a custom rule to manufacture success.

Source visibility and a verified release both require separate approval.

On AKS, an `emptyDir` with `medium: Memory` and `sizeLimit` does not itself promise
`noexec,nosuid,nodev`, and pod PID limits must also be checked. The lab staged
closed-gate Jobs and used an administrator-scoped node operation to set and verify
those restrictions on the exact test containers before execution. That setup was
not part of an escape scenario. The portable manifests do not use that node
operation; from preview6 the vendor action replaces its `noexec` requirement with
a non-root writer, as described in [vendor-elf.md](vendor-elf.md).

[compatibility]: https://cortex-docs.paloaltonetworks.com/compatibility-matrix/readme/kubernetes-platforms-supported.md
[install]: https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.4-cortex-xdr-agent-admin-guide/cortex-xdr-agent-for-linux/install-the-cortex-xdr-agent-for-kubernetes-hosts.md
[profile]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-malware-prevention-profiles.md
