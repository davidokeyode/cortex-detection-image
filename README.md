# Cortex Detection Image

An **unofficial, detection-unverified preview** of benign Linux behavior simulations
for evaluating built-in Palo Alto Networks Cortex XDR agent protections in Cortex
Cloud. This project is not a Palo Alto Networks product or certification.

**A successful script is not a successful detection.** These scenarios map to
documented Linux capabilities, but their exact alert/prevention behavior has not
been verified on AKS. The image contains no Cortex agent, tenant credentials,
custom detection rules, live malware, or externally accessible command listener.

## Scenarios

| ID | Built-in Linux capability | Container action |
| --- | --- | --- |
| `loopback-shell` | Reverse Shell Protection | Fixed shell output over loopback; no commands received or evaluated. |
| `web-child` | Malicious Child Process Protection | A real lighttpd worker invokes a fixed shell CGI handler and `id`, through one local request. |
| `synthetic-credentials` | Credential Gathering Protection | Copy and remove a known synthetic, locked-account credential fixture; no contents logged. Requires explicit container UID 0. |

See the [evidence matrix](docs/detections.md), [safety boundaries](docs/safety.md),
and [verification guide](docs/validation.md). There is no guarantee that every
benign instance of a documented behavior triggers the agent.

## Inspect without executing

Replace `IMAGE` below with the published **digest reference** from the release
handover, for example `<registry-login-server>/cortex-detection-image@sha256:<digest>`.
No command runs a simulation merely by starting the image.

```sh
docker pull IMAGE
docker run --rm IMAGE list
docker run --rm IMAGE describe loopback-shell
docker run --rm IMAGE run-all --dry-run
```

## Execute only in a disposable, isolated lab

Run on a dedicated Linux container host, not a shared or production host. An
agent installed separately on a supported host is required for detection
evaluation. Do not mount host paths, a Docker socket, or credentials.

```sh
docker run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --memory 128m --cpus 0.5 --pids-limit 64 \
  IMAGE run loopback-shell --acknowledge-lab
```

Use the same restrictions for `web-child`. Both listeners bind only to loopback
inside the container; do not publish ports. `--network none` still permits loopback.

The synthetic credential scenario requires an explicit root user **inside the
container**, with all capabilities still dropped:

```sh
docker run --rm --user 0:0 --network none --cap-drop ALL \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --memory 128m --cpus 0.5 --pids-limit 64 \
  IMAGE run synthetic-credentials --acknowledge-lab
```

For a terminal menu, replace `run ... --acknowledge-lab` with `menu` and add `-it`.
The menu requires confirmation before each selected action.

`run-all --acknowledge-lab` is serial and stops on any error. Running all three
requires explicit container UID 0. Cortex may terminate the whole causality chain,
including the runner; **use one disposable container per scenario for reliable
evidence collection**, rather than expecting later scenarios to run after prevention.

Runs emit JSON Lines on stdout and a concise summary on stderr. Each record has
a run ID, UTC timestamp, scenario ID, and `detection_status: unverified`.

| Exit code | Meaning |
| --- | --- |
| 0 | Inspection/dry run completed, or the fixed action executed; not detection success. |
| 2 | Invalid arguments, missing acknowledgement, or cancelled menu. |
| 3 | Required containment/platform/permission checks failed. |
| 4 | Action failed, timed out, or runner could not start it. This does not prove prevention. |
| 5 | Runner/catalog I/O or JSON error. |
| 130 | Operator interruption. |

## Build and verify

The image is currently `linux/amd64` only. Python tooling uses only the standard
library. The pinned Alpine base and distro Python/lighttpd packages remain subject to
normal supply-chain updates; the build applies available distribution updates.
Rebuild and scan before release. No pip, setuptools, or app dependencies are needed.

```sh
python -m unittest discover -s tests -v
docker build --platform linux/amd64 -t cortex-detection-image:local .
docker run --rm cortex-detection-image:local list
```

The build runs unit tests without running scenarios. CI adds dry-run smoke checks
and functional checks inside restricted disposable containers on an ephemeral
hosted runner. It never runs scenario actions directly on the runner host.
These tests do not establish agent detection efficacy.

For the dedicated Azure registry, see [deployment instructions](docs/publication.md).
GitHub remains private; the released image's code and filesystem are public.

## Next phase

Create an isolated AKS cluster, install the supported tenant-generated Cortex XDR
DaemonSet/Helm package separately, confirm license/policies/content/agent health,
and correlate actual Cortex issues and prevention results per scenario.
Follow [the validation checklist](docs/validation.md). Do not advertise verified
coverage or make the source public until that review and explicit approval.
