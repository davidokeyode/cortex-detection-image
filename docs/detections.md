# Detection evidence matrix

Two controls produced **observed local agent security events** during isolated AKS
qualification. The original seven entries remain **detection-unverified**; they
produced no observed events in the L1 test. Console screenshots confirm matching
node, timestamps and issue titles for the two new controls, with two issues each
after two runs.
Individual tenant issue IDs were not supplied. Observed rule names below are not promises of future
alert titles or results.

The observed console titles were **Anti Webshell Protection - 1756707508** (High)
and **Suspicious Process Creation** (Medium), both detected through **XDR Agent**.
The console categorizes both as Malware; this is not evidence of a malicious-file
classification. The controls use only harmless fixtures.
The machine-readable [catalog](../app/catalog.json) is printed by `describe`.

The primary evidence is Palo Alto's [Linux malware profile documentation][profile]
and [Linux malware protection table][malware]. Profile options `Report` and `Block`
control reporting/prevention; `Disabled` does neither. Record the effective setting,
agent/content version, exclusions, and platform for every test.

| Scenario | Documented behavior | Implemented behavior | What still needs proof |
| --- | --- | --- | --- |
| `web-synthetic-credentials` | Behavioral/anti-webshell protection detects suspicious web-server activity; child-process protection examines suspicious process chains. | A real lighttpd CGI child execs `cat /etc/shadow` only after verifying the exact locked synthetic fixture. The loopback response is verified, never logged. | Qualification produced `webshell_sensitive_file_access`, rule ID `bioc.linux.webshell_file_access`, module ID 345, `blocked=false`. Agent logs confirmed successful cloud reporting; the operator confirmed Anti Webshell protection issues. Prevention requires separate proof; no single profile switch is claimed as solely responsible. |
| `agent-report-sanity` | Malicious Child Process Protection supports reporting on matched child-process rules. | Bash launches the original benign marker ELF at the basename recognized by the installed C01 Report Sanity rule. | Qualification produced `SHELL_RULES-C01 Report Sanity`, rule ID `c01_report`, module ID 319, `blocked=false`; the operator confirmed Suspicious Process creation issues. This diagnostic rule is not a documented stable vendor test API; it may change. It is not malware classification or escape detection. |
| `loopback-shell` | Reverse Shell Protection targets standard input/output redirection to network sockets. | `/bin/bash` redirects its streams to a fixed loopback receiver and prints one marker. No socket input is interpreted. | Whether this contained benign form is recognized; Cortex issue/module and prevention action. |
| `web-child` | Malicious Child Process Protection examines known suspicious parent-child relationships. | A real lighttpd service spawns `/bin/sh`, whose fixed CGI handler runs `/usr/bin/id`. | Whether this particular relationship matches current built-in content. Legitimate CGI behavior may not alert. |
| `synthetic-credentials` | Credential Gathering Protection targets credential access/harvesting in a causality chain. | Image-local `/etc/shadow`, containing only locked synthetic accounts, is verified, copied to private scratch, and removed. | Whether the current agent considers this chain suspicious. Simple file access is not assured to alert. |
| `elf-execution` | ELF Execution Examination examines executable ELF files; a separate setting governs unknown files. | An original compiled C program prints one fixed marker from the read-only image and exits. | A benign control, not a positive malware test. Execution does not prove examination; an unknown-file policy block would not prove a malware verdict. |
| `elf-write` | Linux on-write examination can monitor ELF files, selected by extension. | The benign ELF is written as `.elf` to private noexec scratch and removed. | A benign negative control. Do not expect an issue simply because an ELF was written. Agent examination/verdict needs separate evidence. |
| `webshell-file` | Local File Threat Examination analyzes PHP arriving from a web server, documented for Linux agent 8.1.0+. | Loopback lighttpd serves a fixed inert pattern as bytes; the client writes `.php` in private noexec scratch and removes it. | The pattern may be recognized as harmless. It exits unconditionally before the command pattern; no PHP execution takes place. Not a claim of Anti Webshell Protection coverage. |
| `escape-nsenter` | Container Escaping Protection targets escaping attempts. Related [built-in analytics][nsenter] describe nsenter targeting the initialization process. | Check that PID 1 is the container's own runner in the same namespaces; attempt fixed `nsenter` arguments with no capabilities; require OS denial and unchanged namespace identities. | No host PID, host namespace, or actual escape is involved. The blocked call may not satisfy the analytics. Analytics and the prevention module are different detection layers; neither is proved by EPERM. |

Baseline target: **Standard Cortex XDR Linux agent** on supported amd64 nodes,
managed by Cortex Cloud. This is not a Cloud Optimized parity claim. The profile
documentation supports Malicious Child Process Protection in user mode, or kernel
mode with kernel 4.4+. Do not infer exact minimum agent/content versions for the
other modules where the source does not state them.

The catalog distinguishes `behavioral-positive-control`, `synthetic-reporting-control`,
`behavioral-candidate`, `benign-control`,
`inert-file-candidate`, and `os-denied-probe`. Do not promote controls to positive
malware tests or OS denials to Cortex blocks. No documented, vendor-supported
harmless Linux malware-verdict trigger was established for this release. An exact
EICAR file was written and removed in the isolated lab without execution; it did
not produce a security event, and is not included as a working positive test.
The earlier explanation that on-write examination was disabled is withdrawn:
profile screenshots show Local File Threat Examination and on-write ELF
examination enabled, with ELF Execution Examination set to Report. See the
[configuration correction](validation.md#file-examination-configuration-correction).
The cause of the EICAR non-detection was not established. The marker is not an
ELF file, so ELF on-write support alone does not establish EICAR coverage.

The nsenter analytics page lists an activation period of 14 days, training period
of 30 days, and XDR Agent data as required input. Those analytics details are not
requirements inferred for the separate Container Escaping Protection module.

## Deliberately excluded

- The dedicated anti-ransomware module is not listed for Linux in the reviewed
  [module matrix][modules]. Renaming a file is not a substitute.
- Windows/macOS-only modules, custom BIOCs, correlations, and manual hash blocks.
- EICAR/ELF/WildFire samples without confirmed Linux-agent-specific safe testing
  instructions. Generic AV or firewall support is insufficient evidence.
- Working webshells, live malware, real miners, and escape exploits. The inert PHP
  candidate and denied namespace probe above do not substitute for those tests.
- Renamed processes, generic CPU loops, or fake wallet files presented as
  cryptominer detection tests. No safe faithful cryptominer trigger was qualified.
  The explicitly labeled C01 sanity basename above is only a reporting diagnostic,
  never a claim that the harmless ELF is malware.
- Agentless, admission, posture, and image-vulnerability findings are not XDR
  runtime detection results.

If a scenario cannot be made effective without exceeding these safety boundaries,
remove it instead of weakening isolation, inventing a custom rule, or claiming a
generic event proves detection.

[profile]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-malware-prevention-profiles.md
[malware]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/endpoint-protection/malware-protection.md
[modules]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/endpoint-protection/endpoint-protection-modules.md
[nsenter]: https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/kubernetes-nsenter-container-escape.md
