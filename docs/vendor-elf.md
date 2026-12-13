# Official vendor ELF on-write test

This action retrieves the [official Palo Alto WildFire ELF test file][vendor],
writes it, waits 30 seconds and removes it. **It never executes the file.**
The prototype and the exact preview5 digest produced operator-confirmed
**Local Analysis Malware** issues
on Standard agent 9.3.0.220/content 2540-44631. No custom rule, blocked hash or
protection change was used. New image digests and runs require qualification.

## Consent and containment

The portable [Kubernetes manifest](kubernetes.md) deliberately excludes this
online action. It runs only when the operator explicitly opts in through the
image runner and supplies a separately scoped vendor egress exception.

1. Use only a disposable, protected Linux/amd64 lab container. Keep root
   read-only, capabilities dropped, no-new-privileges, no host access or service
   account token, and limits of 0.5 CPU, 128 MiB memory and 64 PIDs.
2. Provide a private 16 MiB `/tmp` mounted `rw,nosuid,nodev,noexec`.
   The action checks these flags. Kubernetes `emptyDir` alone did not establish
   them in the lab; the exact gated container was hardened administratively
   before release. Do not bypass a failed check.
3. Keep ingress and egress denied. For this pod only, temporarily permit TCP 443
   to the currently verified IPv4 address of `wildfire.paloaltonetworks.com`.
   Pin that hostname to the address in the pod's `hostAliases`; TLS still
   validates the hostname/certificate. Do not enable general internet access.
4. Use a standard Kubernetes NetworkPolicy with a `/32` `ipBlock` and TCP 443,
   selected only by this scenario's pod label. The initial FQDN-policy attempt
   failed because this AKS cluster has Cilium L7 proxy disabled. Do not turn on
   cluster-wide L7 features just for this test. Re-resolve the vendor name for
   each new deployment rather than trusting an old address indefinitely.
5. Run the image command:

   ```text
   run vendor-elf-onwrite --acknowledge-lab --allow-vendor-download
   ```

6. Remove the vendor exception after the request, or when the bounded Job ends,
   and verify the original deny-all policy is effective. Delete the owned Job
   and namespace after collecting evidence. The image itself cannot modify
   Kubernetes network policies.

Only a fixed HTTPS GET is made; no local/tenant data is uploaded by this action.
Do not add the vendor sample to the public image unless Palo Alto Networks
explicitly grants redistribution rights.
Proxies and redirects are disabled. The response must be a bounded amd64 ELF
(maximum 1 MiB). It is stored with permissions 0600 in private noexec scratch.
The image contains the downloader, not a redistributed vendor test binary.

The additional consent is intentional: the two existing controls work with
`--network none`, whereas this one requires the narrowly scoped exception.
Do not download the fixture onto a shared workstation, disable antivirus,
restore quarantined files or work around a security product's block. Download
directly in the explicitly approved isolated test workload.

## Profile and evidence

Use **Malware > On-write File Examination > ELF files = Enabled**, with the
remaining [tested settings](profiles.md). The sample is intentionally
malware-classified; Report on an unrelated module does not prevent quarantine.
This lab retained the file through observation, but other policies may remove it.
An interrupted write exits with an error and remains detection-unverified.

Record the run ID, immutable image digest, file SHA-256, UTC time and pod/container
ID. In Cortex, locate the new **Local Analysis Malware** issue and match its file
hash and endpoint. Two agent events may group into one issue; do not infer issue
counts from local events or HTTP acknowledgements.

[vendor]: https://docs.paloaltonetworks.com/advanced-wildfire/administration/configure-advanced-wildfire-analysis/verify-wildfire-submissions/test-a-sample-malware-file
