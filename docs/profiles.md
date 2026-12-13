# Tested profile settings and issue verification

These are the **tested baseline**, not a mathematically minimal set of settings.
The two included actions have created issues with Standard Linux agent
**9.3.0.220**, content **2540-44615**, and healthy user-mode Sensor2
**1.4.3-973** on the protected AKS node. Other versions and Cloud Optimized agents
require separate qualification.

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
| On-write File Examination: ELF files | Enabled | Preserved; not a prerequisite established for the two released actions |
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

The qualified Report-mode events had `blocked=false`. Do not infer malware-file
classification from the console's Malware category, or prevention from a
process exit. Other profile values, including Block, need independent testing.

## Verify the actual issue after every run

1. Record the immutable image digest, scenario/run ID, pod/container ID, node,
   and the `started`/`finished` JSON timestamps (UTC).
2. Open **All Issues** and set **Observation Time** to cover the run and the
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
