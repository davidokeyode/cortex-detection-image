# Detection evidence matrix

The release catalog contains **only issue-confirmed control implementations**.
The exact preview5 digest has new operator-confirmed issues for all three actions.
The preview6 digest, run through the portable malware-file manifest, has an
operator-confirmed Local Analysis Malware issue.
The original two actions produced matching Cortex issues in three lab runs each.
The first two runs per action were screenshot-confirmed. The operator confirmed
the third pair after including 13 December in the console's date filter.
Individual tenant issue IDs were not supplied. New digests/runs still require
end-to-end verification; neither execution nor report delivery proves an issue.

| Released scenario | Built-in capability and action | Observed issue and limits |
| --- | --- | --- |
| `web-synthetic-credentials` | Behavioral/Anti Webshell Protection. A real lighttpd CGI child runs `cat` against the image's exact locked synthetic `/etc/shadow`; no real credentials, request input evaluation or external connection. | Anti Webshell Protection - 1756707508, High. Rule `bioc.linux.webshell_file_access`, name `webshell_sensitive_file_access`, module 345, `blocked=false`. This is not Local File Threat Examination or malicious-file classification. |
| `agent-report-sanity` | Malicious Child Process Protection. Bash launches an exact copy of the original benign ELF under the installed C01 diagnostic basename. | Suspicious Process Creation, Medium. Rule `c01_report`, name `SHELL_RULES-C01 Report Sanity`, module 319, `blocked=false`. Diagnostic pipeline check, not malware, reverse-shell or escape coverage. Not a documented stable vendor test API. |
| `vendor-elf-onwrite` | On-write ELF examination of Palo Alto's official WildFire ELF test file, without execution. | Prototype, exact preview5 digest and exact preview6 digest via the unmodified malware-file manifest: operator-confirmed Local Analysis Malware. Container-correlated modules 311 and 337; the latter carried YARA rule `elf.elf_generic_trojan_9`. Two local events do not establish two issues. Future release digests must be independently qualified. |

The [catalog](../app/catalog.json) contains historical validation, expected issue
titles and policy prerequisites. Its `detection_status: unverified` describes
each new run, not the prior qualification. [Profile settings](profiles.md)
document the tested configuration and exact console checks. The
[validation report](validation.md) preserves chronology and digest-specific
observations.

The verified target was Standard Linux agent 9.3.0.220, content 2540-44615,
with healthy Sensor2 user-mode protection. This is not a guarantee for other
versions or Cloud Optimized agent types. The configuration was not reduced
one switch at a time, so the listed baseline is not claimed to be minimal.

## Experiments do not ship

Seven unsuccessful/negative controls are retained on the archived
[`experiments/preview3-unqualified` branch](https://github.com/davidokeyode/cortex-detection-image/tree/experiments/preview3-unqualified).
Their code, catalog and fixtures are absent from preview4. The
[experiment register](https://github.com/davidokeyode/cortex-detection-image/blob/main/experiments/README.md)
records limitations and promotion requirements.

Benign ELF execution or writes are not positive malware tests. An inert PHP
pattern may correctly be recognized as harmless. A namespace operation denied
by the OS is not Cortex prevention. EICAR did not create an observed event in
the Linux lab; enabling the ELF selector does not establish EICAR coverage.
No profile change is currently qualified as a remedy for those results.

The subsequent official vendor ELF test established positive malware-file
coverage without execution. No positive host-escape test has been established.
Do not substitute:

- Custom BIOCs, correlations, manually blocked hashes or unknown-file blocking.
- Live malware, working webshells or host-escape exploits. The explicitly
  approved offline miner experiment is separate and not a release action.
- Renaming a reporting control and claiming it validates another module.
- Agentless, admission, posture or image-vulnerability findings for an XDR Agent issue.

The [nsenter analytics documentation][nsenter] describes a different detection
layer with activation/training periods, a seven-day deduplication period, and
required XDR Agent data. Those are not promises about the separate Container
Escaping Protection prevention module.

[profile]: https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/endpoint-security/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-malware-prevention-profiles.md
[nsenter]: https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/kubernetes-nsenter-container-escape.md
