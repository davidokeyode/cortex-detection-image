# Cortex Detection Image

An **unofficial, lab-only** Linux container for testing built-in Palo Alto
Networks Cortex XDR agent detections in Cortex Cloud. This is not a Palo Alto
Networks product or certification.

## Release scope: issue-confirmed controls only

Preview5 adds a write-only official vendor ELF test to the two existing controls.
The prototype and the exact published preview5 digest both created
**Local Analysis Malware**. All three actions in that digest have new
operator-confirmed issues. Preview6 changes only the vendor test's containment
so it runs on standard Kubernetes (non-root writer instead of a `noexec`
scratch mount). Its exact digest, applied through the public malware-file
manifest, also produced an operator-confirmed **Local Analysis Malware** issue.
Both offline controls were then retested with that exact preview6 digest on the
original lab and produced operator-confirmed **Anti Webshell Protection** and
**Suspicious Process Creation** issues. See
[validation and publication records](docs/validation.md).
The seven original non-triggering candidates have been removed
from the release code, catalog and fixtures. Their exact source remains on the
archived **`experiments/preview3-unqualified`** branch; see the
[experiment register](https://github.com/davidokeyode/cortex-detection-image/blob/main/experiments/README.md). Older preview images retain their
original contents and are not the issue-only release.

| Scenario | Expected Cortex issue | What it validates |
| --- | --- | --- |
| `web-synthetic-credentials` | **Anti Webshell Protection - 1756707508**, High | A real web-server child reads only the image's verified locked synthetic accounts. Behavioral detection, not malicious-file classification. Requires container UID 0 with no capabilities. |
| `agent-report-sanity` | **Suspicious Process Creation**, Medium | A benign ELF launched by Bash matches the installed C01 Report Sanity rule. Synthetic reporting-path check, not malware, reverse-shell or escape detection. |
| `vendor-elf-onwrite` | **Local Analysis Malware** | Downloads only Palo Alto's official ELF test file inside the test pod, with additional consent, writes it as a non-root user and never executes it. Requires ELF on-write examination and outbound HTTPS from the test pod. |

The original two actions produced issues on three qualification/preview3 runs, using Standard
Linux agent **9.3.0.220**, content **2540-44615**, healthy user-mode Sensor2 and
the [documented lab profile](docs/profiles.md). The first two runs per action were
screenshot-confirmed; the operator confirmed the third after widening the
console date filter to include 13 December. Preview4's exact published digest
was then independently rerun on content **2540-44631**, and the operator confirmed
both new issues. See [digest-specific validation evidence](docs/validation.md).
Every future digest still requires its own end-to-end qualification.

Qualified preview5 (offline manifest):
`dopubliccr.azurecr.io/cortex-detection-image@sha256:7ca3e68249716b7c5bf364fae2f89be2d29f284fa1abb3a9ceb8c3f5ea9ce6b0`.
Qualified preview6 (malware-file manifest):
`dopubliccr.azurecr.io/cortex-detection-image@sha256:e0ec5295702cf5bbc99c0a93e265142d7a4aef5d35d0d56ca497336c2ac11a6c`.
The version and image-source tags of both are locked.

**Successful execution is not successful detection.** The image cannot inspect
your tenant. Its per-run `detection_status` remains `unverified` until an operator
correlates an actual issue. Neither local security events nor HTTP 200 alone
satisfy release qualification. Content, policy and platform changes require
revalidation; the diagnostic rule is not a stable vendor testing API.

There are no bundled malware samples, working webshells, real credentials,
custom rules, hash blocks, miners or host-escape exploits in the release image.
The vendor test file is fetched only after explicit consent and is never
executed. No container-escape, cryptominer, credential-gathering-module or
exploit-module coverage is claimed.

## Configure and inspect

Follow [Profile settings and issue verification](docs/profiles.md) first. No
profile change was needed for the three qualified controls in the existing lab.
The profile is not globally report-only: independent file-remediation settings
remain enabled.

Replace `IMAGE` with the immutable digest reference from the release handover:
`<registry-login-server>/cortex-detection-image@sha256:<digest>`.

```sh
docker pull IMAGE
docker run --rm IMAGE list
docker run --rm IMAGE describe web-synthetic-credentials
docker run --rm IMAGE run-all --dry-run
```

Normal startup only displays help. `list`, `describe`, and dry-run never execute
detection actions. Retired experimental IDs are rejected rather than silently
aliased to a different detection.

## Kubernetes quickstart: same manifest on any provider

The [Kubernetes quickstart](docs/kubernetes.md) runs the two qualified
offline controls on AKS, EKS, GKE, or on-premises Kubernetes using only `curl`
to download and `kubectl` to deploy:

```sh
curl -fLO https://raw.githubusercontent.com/davidokeyode/cortex-detection-image/main/deploy/cortex-tests.yaml
kubectl apply -f cortex-tests.yaml
```

The manifest creates isolated, one-shot Jobs. The test pods have no ingress or
egress and require a CNI that enforces standard Kubernetes NetworkPolicy.

The malware-file test is a separate, opt-in manifest with the same two steps:

```sh
curl -fLO https://raw.githubusercontent.com/davidokeyode/cortex-detection-image/main/deploy/cortex-malware-test.yaml
kubectl apply -f cortex-malware-test.yaml
```

Its pod downloads a fresh official test file directly from Palo Alto, so it
needs outbound DNS and HTTPS. The sample is never bundled in or redistributed
by the image, because redistribution permission has not been established.
See the quickstart for Cortex verification, cleanup, and portability boundaries.

## Run only in a disposable isolated lab

The separately installed Cortex agent must protect the Linux host. Never run
actions on a shared or production host or mount host files or credentials.

```sh
docker run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --memory 128m --cpus 0.5 --pids-limit 64 \
  IMAGE run agent-report-sanity --acknowledge-lab

docker run --rm --user 0:0 --network none --cap-drop ALL \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --memory 128m --cpus 0.5 --pids-limit 64 \
  IMAGE run web-synthetic-credentials --acknowledge-lab
```

Use **one disposable container per scenario**. Do not publish ports or add
capabilities. The web handler binds only to container loopback, accepts no command
input, and verifies the synthetic fixture and response without printing secrets.
See [safety boundaries](docs/safety.md).

For the terminal menu, add `-it` and use `menu`; each choice requires confirmation.
The vendor action additionally requires typing `DOWNLOAD`, or passing
`--allow-vendor-download` on the CLI. It refuses UID 0, proxies, redirects and
non-ELF/oversized responses. See [vendor test isolation](docs/vendor-elf.md).
`run-all` cannot complete in one container: the web control requires UID 0
and the vendor action refuses it. Without the download opt-in, `run-all`
refuses before executing anything. Run each action in its own container,
because prevention may also terminate a whole chain.

JSON Lines include a run ID, UTC timestamp, scenario ID, test kind and execution
outcome. The separate historical `validation` metadata shown by `describe`
does not declare the current run detected.

| Exit code | Meaning |
| --- | --- |
| 0 | Inspection/dry run or action completed; not proof of an issue. |
| 2 | Invalid/retired scenario, missing acknowledgement, or cancelled menu. |
| 3 | Required containment/platform/permission checks failed. |
| 4 | Action failed, timed out, or could not start; not proof of prevention. |
| 5 | Runner/catalog I/O or JSON error. |
| 130 | Operator interruption. |

## Build and verify

The image is `linux/amd64`. Python uses the standard library. A build-stage-only
compiler creates the original harmless ELF; the final image has no compiler or
PHP interpreter.

```sh
python -m unittest discover -s tests -v
docker build --platform linux/amd64 -t cortex-detection-image:local .
sh scripts/check-image.sh cortex-detection-image:local
```

Build checks exercise the two offline controls in restricted containers, verify
vendor consent, UID 0 refusal and no-egress failure with exec-capable scratch,
reject all retired IDs, and check that
experimental fixtures are absent. They do not download the vendor fixture or establish
Cortex efficacy. [Publication](docs/publication.md) additionally requires scans,
an anonymous digest pull, and independent issue-level qualification.

The GitHub repository, including its history and archived branch, is public.
The published image's code and filesystem are also public. Tenant evidence,
agent installers and deployment credentials must remain outside both.
The [validation report](docs/validation.md) preserves historical observations
and the enabled-only ELF-write CPU study; that benchmark is not a release action
and does not establish the on-write setting's isolated overhead.
