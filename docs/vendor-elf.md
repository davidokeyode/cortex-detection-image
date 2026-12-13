# Official vendor ELF on-write test

This action retrieves the [official Palo Alto WildFire ELF test file][vendor],
writes it, waits 30 seconds and removes it. **It never executes the file.**
The prototype, the exact preview5 digest and the exact preview6 digest (via
the unmodified Kubernetes manifest) produced operator-confirmed
**Local Analysis Malware** issues
on Standard agent 9.3.0.220/content 2540-44631. No custom rule, blocked hash or
protection change was used. New image digests and runs require qualification.

## Consent and containment

Applying the separate [malware-file manifest](kubernetes.md#optional-malware-file-test-separate-manifest)
is the explicit opt-in. It is the supported way to run this action on AKS, EKS,
GKE or on-premises Kubernetes. The two offline controls never download anything.

1. Use only a disposable, protected Linux/amd64 lab container. Keep root
   read-only, capabilities dropped, no-new-privileges, no host access or service
   account token, and limits of 0.5 CPU and 128 MiB memory.
2. Run as a **non-root UID** (the manifest uses 10001). The runner refuses UID 0
   for this action. Provide a private 16 MiB memory-backed `/tmp`. Preview5
   also required `/tmp` mounted `noexec,nosuid,nodev`, but Kubernetes
   `emptyDir` cannot set mount options, so that test could not run on standard
   clusters. From preview6 the action relies on portable controls instead: a
   non-root, capability-free writer, file mode 0600, and no code path that
   executes the file. Docker users can still add `noexec` as extra hardening.
3. Deny ingress. Allow egress only to DNS and TCP 443 on public addresses, for
   the test pod only. Standard NetworkPolicy cannot filter by hostname, so the
   downloader enforces the single fixed URL itself. Do not enable cluster-wide
   L7/FQDN features just for this test. Preview5's lab qualification used a
   stricter `/32` policy pinned to a freshly resolved vendor address; that is
   not portable because the address can change.
4. The image command is:

   ```text
   run vendor-elf-onwrite --acknowledge-lab --allow-vendor-download
   ```

5. Delete the manifest after collecting evidence; this removes the Job, the
   egress policy and the namespace. The image itself cannot modify Kubernetes
   network policies.

Only a fixed HTTPS GET is made; no local/tenant data is uploaded by this action.
Do not add the vendor sample to the public image unless Palo Alto Networks
explicitly grants redistribution rights.
Proxies and redirects are disabled. The response must be a bounded amd64 ELF
(maximum 1 MiB). It is stored with permissions 0600 in private scratch.
The image contains the downloader, not a redistributed vendor test binary.

The additional consent is intentional: the two existing controls work with
no network access, whereas this one needs outbound HTTPS.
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
