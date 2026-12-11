# Verification status and AKS checklist

**Cortex detections: unverified.** Local unit tests, cloud builds, image scans,
and anonymous pulls establish different properties, not agent efficacy.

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

[compatibility]: https://cortex-docs.paloaltonetworks.com/compatibility-matrix/readme/kubernetes-platforms-supported.md
[install]: https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.4-cortex-xdr-agent-admin-guide/cortex-xdr-agent-for-linux/install-the-cortex-xdr-agent-for-kubernetes-hosts.md
