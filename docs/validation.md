# Verification status and AKS checklist

**Two controls produced agent detections and cloud reports; matching Cortex issues
are screenshot-confirmed.** Unit tests, cloud builds, image scans, and anonymous pulls establish
different properties, not agent efficacy.

## AKS qualification observations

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

## Phase 1 evidence

Retain outside the source/image: test output, source commit, image digest,
dependency/secret scan output, SBOM if available, build ID, anonymous-pull result,
registry settings, and proof the GitHub repository is private. Do not commit raw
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

## Interpret the additional probes correctly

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
not part of an escape scenario. Do not weaken restrictions to bypass this check.

[compatibility]: https://cortex-docs.paloaltonetworks.com/compatibility-matrix/readme/kubernetes-platforms-supported.md
[install]: https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.4-cortex-xdr-agent-admin-guide/cortex-xdr-agent-for-linux/install-the-cortex-xdr-agent-for-kubernetes-hosts.md
[profile]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-malware-prevention-profiles.md
