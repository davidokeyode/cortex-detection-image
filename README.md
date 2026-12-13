# Cortex Detection Image

An **unofficial, lab-only** Linux container for testing built-in Palo Alto
Networks Cortex XDR agent detections in Cortex Cloud. This is not a Palo Alto
Networks product or certification.

## Release scope: issue-confirmed controls only

Preview5 adds a write-only official vendor ELF test to the two existing controls.
The prototype and the exact published preview5 digest both created
**Local Analysis Malware**. All three actions in that digest have new
operator-confirmed issues.
The seven original non-triggering candidates have been removed
from the release code, catalog and fixtures. Their exact source remains on the
private **`experiments/preview3-unqualified`** branch; see the
[experiment register](https://github.com/davidokeyode/cortex-detection-image/blob/main/experiments/README.md). Older preview images retain their
original contents and are not the issue-only release.

| Scenario | Expected Cortex issue | What it validates |
| --- | --- | --- |
| `web-synthetic-credentials` | **Anti Webshell Protection - 1756707508**, High | A real web-server child reads only the image's verified locked synthetic accounts. Behavioral detection, not malicious-file classification. Requires container UID 0 with no capabilities. |
| `agent-report-sanity` | **Suspicious Process Creation**, Medium | A benign ELF launched by Bash matches the installed C01 Report Sanity rule. Synthetic reporting-path check, not malware, reverse-shell or escape detection. |
| `vendor-elf-onwrite` | **Local Analysis Malware** | Downloads only Palo Alto's official ELF test file with additional consent, writes it in noexec scratch and never executes it. Requires ELF on-write examination and temporary vendor-only HTTPS egress. |

The original two actions produced issues on three qualification/preview3 runs, using Standard
Linux agent **9.3.0.220**, content **2540-44615**, healthy user-mode Sensor2 and
the [documented lab profile](docs/profiles.md). The first two runs per action were
screenshot-confirmed; the operator confirmed the third after widening the
console date filter to include 13 December. Preview4's exact published digest
was then independently rerun on content **2540-44631**, and the operator confirmed
both new issues. See [digest-specific validation evidence](docs/validation.md).
Every future digest still requires its own end-to-end qualification.

Qualified preview5:
`dopubliccr.azurecr.io/cortex-detection-image@sha256:7ca3e68249716b7c5bf364fae2f89be2d29f284fa1abb3a9ceb8c3f5ea9ce6b0`.
Both the version and image-source tags are locked.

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

## Kubernetes quickstart: download, then run once

For the dedicated AKS lab, the [two-command quickstart](docs/kubernetes.md)
downloads this private repository and runs all three verified actions once:

```powershell
gh repo clone davidokeyode/cortex-detection-image
python .\cortex-detection-image\deploy\run.py --resource-group rg-cortex-aks-lab-uks --cluster aks-cortex-lab-uks --acknowledge-lab --allow-vendor-download --allow-node-hardening
```

Requires authenticated GitHub/Azure CLIs, Python, kubectl/kubelogin, and
administrative access to a disposable single-node Ubuntu AKS/Cilium lab.
The helper applies the [manifest](deploy/cortex-tests.json), hardens only the
exact test containers through Azure VMSS Run Command, verifies isolation, runs
each action once, and removes the temporary vendor network exception.
It does not change Cortex policies or cluster-wide settings.
Applying the manifest alone leaves Jobs suspended; do not bypass the helper.
See the quickstart for prerequisites, results, cleanup and interruption behavior.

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
`--allow-vendor-download` on the CLI. It refuses proxies, redirects and
non-ELF/oversized responses. See [vendor test isolation](docs/vendor-elf.md).
`run-all --acknowledge-lab --allow-vendor-download` requires container UID 0
and the scoped vendor network exception, and stops on any error. Without the
download opt-in, `run-all` refuses before executing anything.
Separate runs are preferable because prevention may terminate a whole chain.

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
vendor consent and no-egress failure, reject all retired IDs, and check that
experimental fixtures are absent. They do not download the vendor fixture or establish
Cortex efficacy. [Publication](docs/publication.md) additionally requires scans,
an anonymous digest pull, and independent issue-level qualification.

GitHub stays private. The published image's code and filesystem are public.
The [validation report](docs/validation.md) preserves historical observations
and the enabled-only ELF-write CPU study; that benchmark is not a release action
and does not establish the on-write setting's isolated overhead.
