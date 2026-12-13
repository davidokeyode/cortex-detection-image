# Unqualified experiments - excluded from the release image

The exact experimental code, catalog, fixtures and safety tests are preserved on
the archived branch
[`experiments/preview3-unqualified`](https://github.com/davidokeyode/cortex-detection-image/tree/experiments/preview3-unqualified),
at commit `d11394d9043c66af116e480107644673af88834b`.
Keeping that frozen source avoids duplicating or silently changing the experiments.
Neither this directory nor those action implementations are copied into preview4.
There is no experimental build target or switch in the release runner.

| Archived ID | Qualification result | What is missing |
| --- | --- | --- |
| `loopback-shell` | No observed issue in repeated tests. | A supported bounded reverse-shell trigger; Report was already configured. |
| `web-child` | No observed issue. | A matching suspicious chain; ordinary CGI spawning `id` is not inherently malicious. |
| `synthetic-credentials` | No observed issue. | Copying a synthetic fixture alone did not match. The separate released web-server chain did. |
| `elf-execution` | Benign execution; earlier examination showed Unknown. | A supported harmless positive malware-verdict procedure, not a benign executable. |
| `elf-write` | Benign write; no issue. Related CPU study confirmed some on-write scans. | A supported positive malware-verdict procedure; scan evidence alone is insufficient. |
| `webshell-file` | Inert PHP; no issue. | A safe supported Local File Threat trigger. Enabled examination does not require benign files to alert. |
| `escape-nsenter` | OS denied namespace entry; no observed issue. | A safe supported prevention trigger. Container PID 1 is not host PID 1; EPERM is not an agent detection. |

EICAR was a separate lab-only write/hold/remove experiment, not a catalog entry.
It did not create an observed event. Do not add it to the release based on generic
AV support or the ELF selector; EICAR is not ELF.

## Promotion rule

An experiment can re-enter the release only after:

1. Its safe, bounded action maps to the claimed built-in Linux capability.
2. Exact applied profile settings, platform and agent/content versions are recorded.
3. The candidate digest produces a container-correlated event and a matching
   **actual Cortex issue**, with observation time and expected title/rule.
4. Repetition demonstrates the result is reproducible in that configuration.
5. Its code, fixtures, tests and profile documentation pass the publication gates.

Do not rename one working reporting control to pretend it validates another
module, invent custom rules, block a harmless hash, enable unknown-file blocking
and call it malware classification, or weaken isolation to obtain an alert.
No profile adjustment is currently claimed to fix these archived actions.
Any proposed adjustment needs operator review and an independent test.

Related nsenter analytics are not the Container Escaping Protection module:
their [documentation](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/kubernetes-nsenter-container-escape.md)
lists activation, training and deduplication periods and required XDR Agent data.
Enabling telemetry alone does not prove an immediate issue will be created.

## Additional supported qualification targets

- **Cryptominers Protection:** documented for Linux and currently Report in the
  lab. No positive test implementation has been qualified. Neither a generic CPU
  stress test nor a renamed harmless process validates cryptominer detection.
- **Exploit code execution prevention:** a supported protection category with
  specific Linux modules and protected-process requirements, not a generic
  "any code execution" detector. No positive exploit test implementation has been
  qualified. The lab's Known Vulnerable Processes and OS Exploit settings are
  Report; Additional Processes is disabled with no entries. A custom test
  executable may need explicitly approved enrollment and process restart.

Credential gathering and container escaping remain the distinct archived targets
above. The successful Anti Webshell issue is not reassigned to the credential
module. See the [current configuration and platform distinctions](../docs/profiles.md#additional-supported-protections-not-yet-qualified-tests).

## Subsequent live investigations

The [validation report](../docs/validation.md#additional-live-experiments-not-release-claims)
records new pod-IP shell, web-originated namespace, real synthetic `unshadow`,
glibc fixed-memory execution and explicitly approved offline XMRig tests.
The actual miner generated file-analysis evidence, not a Cryptominers Protection
event; the other dedicated-module candidates did not create correlated events.
They were not promoted. Temporary experimental images were deleted after testing.

The official vendor ELF write-only procedure did create a new matching malware
issue, repeated from preview5's exact digest. That procedure alone was promoted
as `vendor-elf-onwrite`, with separate download consent and vendor-only egress.
