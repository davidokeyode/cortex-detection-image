# Detection evidence matrix

All three entries are **capability-documented, simulation-implemented,
detection-unverified**. No exact alert title or rule identifier is asserted.
The machine-readable [catalog](../app/catalog.json) is printed by `describe`.

The primary evidence is Palo Alto's [Linux malware profile documentation][profile]
and [Linux malware protection table][malware]. Profile options `Report` and `Block`
control reporting/prevention; `Disabled` does neither. Record the effective setting,
agent/content version, exclusions, and platform for each future test.

| Scenario | Documented behavior | Implemented behavior | What still needs proof |
| --- | --- | --- | --- |
| `loopback-shell` | Reverse Shell Protection targets standard input/output redirection to network sockets. | `/bin/bash` redirects its streams to a fixed loopback receiver and prints one marker. No socket input is interpreted. | Whether this contained benign form is recognized; Cortex issue/module and prevention action. |
| `web-child` | Malicious Child Process Protection examines known suspicious parent-child relationships. | A real lighttpd service spawns `/bin/sh`, whose fixed CGI handler runs `/usr/bin/id`. | Whether this particular relationship matches current built-in content. Legitimate CGI behavior may not alert. |
| `synthetic-credentials` | Credential Gathering Protection targets credential access/harvesting in a causality chain. | Image-local `/etc/shadow`, containing only locked synthetic accounts, is verified, copied to private scratch, and removed. | Whether the current agent considers this chain suspicious. Simple file access is not assured to alert. |

Baseline target: **Standard Cortex XDR Linux agent** on supported amd64 nodes,
managed by Cortex Cloud. This is not a Cloud Optimized parity claim. The profile
documentation supports Malicious Child Process Protection in user mode, or kernel
mode with kernel 4.4+. Do not infer exact minimum agent/content versions for the
other modules where the source does not state them.

## Deliberately excluded

- The dedicated anti-ransomware module is not listed for Linux in the reviewed
  [module matrix][modules]. Renaming a file is not a substitute.
- Windows/macOS-only modules, custom BIOCs, correlations, and manual hash blocks.
- EICAR/ELF/WildFire samples without confirmed Linux-agent-specific safe testing
  instructions. Generic AV or firewall support is insufficient evidence.
- Anti-webshell, cryptominer, and escape capabilities exist in the Linux table,
  but this project has no admitted safe faithful test for them. It does not ship
  executable web shells, live malware, real miners, or escape exploits.
- Agentless, admission, posture, and image-vulnerability findings are not XDR
  runtime detection results.

If a scenario cannot be made effective without exceeding these safety boundaries,
remove it instead of weakening isolation, inventing a custom rule, or claiming a
generic event proves detection.

[profile]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-malware-prevention-profiles.md
[malware]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/endpoint-protection/malware-protection.md
[modules]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/endpoint-protection/endpoint-protection-modules.md
