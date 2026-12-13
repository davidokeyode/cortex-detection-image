# Tested profile settings and issue verification

These are the **tested baseline**, not a mathematically minimal set of settings.
The original two actions have created issues with Standard Linux agent
**9.3.0.220**, content **2540-44615**, and healthy user-mode Sensor2
**1.4.3-973** on the protected AKS node. Other versions and Cloud Optimized agents
require separate qualification.

Preview4 was also verified on content **2540-44631**, with the same applied
settings and two newly operator-confirmed issues. See
[digest-specific results](validation.md#preview4-release-boundary).
The added official vendor ELF prototype created an operator-confirmed
**Local Analysis Malware** issue on content **2540-44631**, with no profile change.

## Lab profile

1. Open **Inventory > Endpoints > Policy Management > Prevention > Profiles**.
2. Select the Linux **Malware** profile used by the dedicated lab policy.
   Use the **Standard** agent tab, not Cloud Optimized.
3. Review the settings below. Do not apply a test policy to production endpoints.
   In the validated lab these values were already applied: **no change was needed**.
4. In the lab policy, confirm this profile and the intended Agent Settings profile
   are assigned to the protected node. Check rule scope and precedence.
5. After any approved change, wait for a successful endpoint check-in and verify
   the applied profile/options on the endpoint. Saving a profile is not proof
   that an endpoint received it.

| Profile setting | Tested value | Relevant released action |
| --- | --- | --- |
| Global Behavioral Threat Protection Rules | Report | Web-server credential access; preserved baseline for both controls |
| Anti Webshell Protection | Report | `web-synthetic-credentials` |
| Malicious Child Process Protection | Report | Both controls |
| Malicious Child Process Protection: Protection Mode | Normal | Both controls |
| ELF Execution Examination | Report | Benign ELF used by `agent-report-sanity` |
| Unknown ELF action | Run Local Analysis | Same; unknown-file blocking was not used |
| Upload ELF files for cloud analysis | Enabled | Preserved ELF baseline |
| Treat Grayware as Malware | Disabled | Preserved ELF baseline |
| Local File Threat Examination | Enabled | Preserved, but not the behavioral Anti Webshell module |
| Local File Threat: Terminate Malicious Processes / Quarantine Malicious Files | Enabled / Enabled | Preserved; profile is not globally report-only |
| On-write File Examination: ELF files | Enabled | `vendor-elf-onwrite`; no execution of the vendor sample |
| Breach and Attack Simulation Tools Settings | Disabled | Preserved baseline; this is not an alert-generation switch |

The sanity action additionally depends on the **installed built-in C01 Report
Sanity rule**. There is no profile toggle that guarantees that diagnostic rule
exists in every content version. Do not create a replacement custom rule.

The lab's general EDR collection was disabled, yet both agent security-event
issues were created. Do not enable EDR solely to repair these two controls.
Separate analytics may need EDR data; this image does not claim to validate them.

Agent health, DSE/ECL collection, the supported protection mode and cloud
connectivity must be functional. An administrator can inspect the agent using:

```sh
/opt/traps/bin/cytool health
/opt/traps/bin/cytool status
/opt/traps/bin/cytool event_collection query
```

Expected baseline: `Health ok`, Sensor2 running, DSE/ECL enabled. Do not treat
a Ready Kubernetes pod as proof of a healthy endpoint protection engine.
Never publish raw policy exports, API credentials or agent packages.

## Per-action acceptance

| Action | Container identity | Expected issue | Expected local rule |
| --- | --- | --- | --- |
| `web-synthetic-credentials` | UID 0; all capabilities dropped | Anti Webshell Protection - 1756707508 (High) | `bioc.linux.webshell_file_access` / `webshell_sensitive_file_access` |
| `agent-report-sanity` | UID 10001; all capabilities dropped | Suspicious Process Creation (Medium) | `c01_report` / `SHELL_RULES-C01 Report Sanity` |
| `vendor-elf-onwrite` | UID 10001 (UID 0 refused); all capabilities dropped; private scratch; DNS and public HTTPS egress only | Local Analysis Malware | Modules 311 and 337 observed; YARA rule `elf.elf_generic_trojan_9` on the latter |

For the vendor-file action, additionally correlate the SHA-256 printed by the
runner. A fresh vendor download has a new hash. This is an ELF examination test,
not EICAR, a kernel-module test, or validation of a separate behavioral protection.
See [download consent and isolation](vendor-elf.md).

The qualified Report-mode events had `blocked=false`. Do not infer malware-file
classification from the console's Malware category, or prevention from a
process exit. Other profile values, including Block, need independent testing.

## Verify the actual issue after every run

1. Record the immutable image digest, scenario/run ID, pod/container ID, node,
   and the `started`/`finished` JSON timestamps (UTC).
2. Open **Cases & Issues > Issues** and set **Observation Time** to cover the run and the
   console's timezone. For a run crossing midnight, include both calendar days.
   In the lab, a filter ending on **12 December 2026** hid runs from
   **13 December 2026 at 00:51:40 and 00:52:15 UTC**.
3. Set **Issue Domain = Security** and **Detection Method = XDR Agent**.
   Refresh and locate the protected node in **Asset Names**. Remove any unrelated
   saved filters that exclude the run.
4. Find the expected title above at the new observation time. Open the issue and
   check the process chain and container/pod attribution where available.
5. Retain the issue ID, title, observation time, asset, rule and action outside
   the public image. If screenshots are used, include the date filter and times.
6. If no matching issue exists, record **not qualified for this run**. Local
   events and a cloud HTTP 200 establish generation/delivery, not issue visibility.
   Investigate suppression, grouping, deduplication and filters without assuming
   any one of them is the cause.

Do not count an old issue as a new result. Do not approve a new release solely
because its unit tests pass or because its source resembles a previous digest.

## Changing other profiles

No settings are currently recommended as a guaranteed fix for the archived
malware, reverse-shell or escape experiments. Those modules were enabled or
reporting during qualification, but their harmless actions did not create issues.
Changing Report to Block does not make a benign file malicious. Review a
supported positive-test procedure first, then agree any lab-only change, verify
the applied setting, test, and restore the approved baseline.

References:
[Linux malware profiles](https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-malware-prevention-profiles.md),
[Linux protection capabilities](https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/endpoint-protection/malware-protection.md).

## Additional supported protections: not yet qualified tests

The following capabilities are supported on Linux. Their exclusion from the
release means **a positive test has not been qualified**, not that Cortex lacks
the protection. A live read on 13 December 2026 found:

| Capability | Endpoint-applied configuration | Qualification boundary |
| --- | --- | --- |
| Cryptominers Protection | `cryptominers.mode = report` | No safe positive cryptominer test has been qualified. A CPU loop or renamed process is not evidence of this module. |
| Credential Gathering Protection | `passwordStealing.mode = report` | The archived synthetic-file copy did not create an issue. The released web-server read created Anti Webshell Protection, not this module. |
| Container Escaping Protection | `containerEscapingProtection.mode = report` | The archived namespace probe was denied by the OS and did not validate agent escape detection. No actual host escape is attempted. |
| Exploit: Known Vulnerable Processes | `vulnerableApps.mode = report`, `webServicesExploitProtection = enabled` | Supported process coverage must be checked before testing a specific exploit module. |
| Exploit: Operating System Exploit Protection | `osKernelExploits.mode = report` | No kernel exploit or privilege escalation test is included. |
| Exploit: Additional Processes | `additionalProcesses.mode = disabled`, empty process list | A custom benign exploit-test executable is not automatically enrolled through this setting. |

No change to the three Malware settings is currently requested: they already
report matched detections. Quarantine settings are separate from Report; do not
describe the entire profile as non-remediating.

**Code execution prevention** is an exploit-protection category, not proof that
running arbitrary code creates an issue. The Linux module matrix lists ROP,
Shellcode Protection, SO Hijacking, Java Deserialization and Brute Force
Protection among Linux-supported protections. The separate Malware capability
**In-process shellcode protection** is Windows-only in that matrix; do not
conflate it with Linux exploit Shellcode Protection. Likewise, Data Execution
Prevention (DEP) is not listed as a Linux agent module there.

The [agent 9.3 Linux requirements](https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.3/cortex-xdr-agent-for-linux/cortex-xdr-agent-for-linux-requirements.md)
require **glibc** for containerized ROP Mitigation and Brute Force Protection;
without it those two modules are disabled. The Alpine release uses musl, so
those experiments need a separate glibc-based image. This does not disable all
other protection modules. The
[9.3 operation-mode table](https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.3/cortex-xdr-agent-for-linux.md)
also excludes Kernel Integrity Monitoring/Kernel Module Examination and Local
Privilege Escalation from user mode; the lab uses Sensor2 user mode.

The protected-process list includes real `lighttpd`, `nginx`, `apache2`, `java`
and `node` processes. Launching these normally is not an exploitation test, and
a renamed benign executable is not a substitute for verifying process coverage.
If a future bounded test needs a custom process, first agree the exact executable
and technique, then request a **lab-only** Additional Processes entry in Report
mode. Do not add wildcards or switch to Block just to obtain an issue. After an
approved action-mode change, restart the affected test process: the vendor
documents that Brute Force, Java Deserialization, ROP and SO Hijacking require
this for the process and its forked children. Enrolment still does not guarantee
a positive test.

The generic file-analysis-flow examples include Windows/macOS-specific stages.
Use the Linux capability/module and profile tables for Linux applicability.
The flow explicitly allows processes to continue if no malicious behavior is
detected; it does not promise an issue for every benign file or program.

Sources:
[Malware protection (Linux)](https://cortex-docs.paloaltonetworks.com/cortex-xdr/protect-your-endpoints/endpoint-protection/malware-protection.md),
[Exploit protection](https://cortex-docs.paloaltonetworks.com/cortex-xdr/protect-your-endpoints/endpoint-protection/exploit-protection.md),
[Capabilities and module matrix](https://cortex-docs.paloaltonetworks.com/cortex-xdr/protect-your-endpoints/endpoint-protection/endpoint-protection-capabilities.md),
[Protected processes](https://cortex-docs.paloaltonetworks.com/cortex-xdr/protect-your-endpoints/endpoint-protection/processes-protected-by-exploit-security-policy.md),
[Linux exploit-profile configuration](https://cortex-docs.paloaltonetworks.com/cortex-xdr/protect-your-endpoints/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-exploit-prevention-profiles.md),
[File-analysis flow](https://cortex-docs.paloaltonetworks.com/cortex-xdr/protect-your-endpoints/endpoint-protection/file-analysis-and-protection-flow.md).
