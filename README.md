# Cortex Detection Image

An **unofficial preview** of benign Linux detection controls and behavior simulations
for evaluating built-in Palo Alto Networks Cortex XDR agent protections in Cortex
Cloud. This project is not a Palo Alto Networks product or certification.

**A successful script is not a successful detection.** These scenarios map to
documented Linux capabilities. Two controls produced actual agent security events
in an isolated AKS qualification lab. Console screenshots confirm **two High
Anti Webshell Protection issues and two Medium Suspicious Process Creation issues**
with matching node and timestamps after two runs of each control. The original
seven scenarios did not produce observed security events
under that lab's L1 policy. A subsequent full retest reproduced both positive
controls with cloud acknowledgements; those new reports are not independently
console-confirmed. Enabled-state ELF-write CPU observations and their limitations
are recorded in the [validation report](docs/validation.md#enabled-only-elf-write-cpu-observation).
The image contains no Cortex agent, tenant credentials,
custom detection rules, live malware, or externally accessible command listener.

## Scenarios

| ID | Built-in Linux capability | Container action |
| --- | --- | --- |
| `web-synthetic-credentials` | Behavioral Threat Protection / Anti Webshell Protection | A real web-server child reads only verified locked synthetic accounts. **Observed rule: `webshell_sensitive_file_access`.** Requires container UID 0. |
| `agent-report-sanity` | Malicious Child Process Protection | A benign ELF invokes the installed C01 reporting sanity rule. **Synthetic pipeline control, not malware detection.** |
| `loopback-shell` | Reverse Shell Protection | Fixed shell output over loopback; no commands received or evaluated. |
| `web-child` | Malicious Child Process Protection | A real lighttpd worker invokes a fixed shell CGI handler and `id`, through one local request. |
| `synthetic-credentials` | Credential Gathering Protection | Copy and remove a known synthetic, locked-account credential fixture; no contents logged. Requires explicit container UID 0. |
| `elf-execution` | ELF Execution Examination | Execute an original, benign marker program. **Benign control, not a malware sample.** |
| `elf-write` | On-write File Examination (ELF) | Write and remove the benign program with a `.elf` extension; no execution from scratch. **Benign control.** |
| `webshell-file` | Local File Threat Examination | Download a fixed inert PHP pattern from loopback HTTP, write and remove it; never execute or serve it as PHP. |
| `escape-nsenter` | Container Escaping Protection; related built-in nsenter analytics | Attempt namespace entry into container PID 1, require OS permission denial, and verify unchanged namespace identities. Requires UID 0, still without capabilities. **Not an actual host escape.** |

See the [evidence matrix](docs/detections.md), [safety boundaries](docs/safety.md),
and [verification guide](docs/validation.md). There is no guarantee that every
benign instance of a documented behavior triggers the agent.

**Start with `web-synthetic-credentials` in Report mode.** This produced an actual
behavioral event, and the agent confirmed successful cloud reporting. The separate
`agent-report-sanity` control depends on an installed diagnostic rule; it is not a
documented stable vendor API. Both were qualified on Standard Linux agent
9.3.0.220, content 2540-44615, with user-mode protection. This does not guarantee a
new run or another version will alert. The catalog's `validation` records prior
observations; `detection_status: unverified` always describes the current run.

The ELF controls exercise file-write/execution paths; they do **not** validate a
malicious-file verdict. The namespace probe provides escape-related process
telemetry, not a successful escape or proof of Cortex prevention. Expected OS
denial must not be reported as an agent block. Each JSON record identifies the
`test_kind` so controls and probes cannot be confused with verified detections.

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
  IMAGE run agent-report-sanity --acknowledge-lab
```

Use the same restrictions for `loopback-shell`, `web-child`, `elf-execution`, `elf-write`, and
`webshell-file`. All listeners bind only to loopback
inside the container; do not publish ports. `--network none` still permits loopback.

Both synthetic credential scenarios and the namespace probe require an explicit root
user **inside the container**, with all capabilities still dropped:

```sh
docker run --rm --user 0:0 --network none --cap-drop ALL \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --memory 128m --cpus 0.5 --pids-limit 64 \
  IMAGE run web-synthetic-credentials --acknowledge-lab
```

To run the denied namespace probe, use the same command with `run escape-nsenter`.
Do not add capabilities, host namespaces, or privileged mode to make `nsenter`
succeed. PID 1 must remain the image's default Python runner.

For a terminal menu, replace `run ... --acknowledge-lab` with `menu` and add `-it`.
The menu requires confirmation before each selected action.

`run-all --acknowledge-lab` is serial and stops on any error. Running all nine
requires explicit container UID 0. Cortex may terminate the whole causality chain,
including the runner; **use one disposable container per scenario for reliable
evidence collection**, rather than expecting later scenarios to run after prevention.

Runs emit JSON Lines on stdout and a concise summary on stderr. Each record has
a run ID, UTC timestamp, scenario ID, and `detection_status: unverified`.
For `escape-nsenter`, successful scenario completion means the expected OS denial
was observed, not that namespace entry succeeded.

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
Rebuild and scan before release. No pip, setuptools, or Python app dependencies are
needed. A build-stage-only compiler produces the original benign ELF fixture;
the final image has no compiler or PHP interpreter.

```sh
python -m unittest discover -s tests -v
docker build --platform linux/amd64 -t cortex-detection-image:local .
docker run --rm cortex-detection-image:local list
sh scripts/check-image.sh cortex-detection-image:local
```

The build runs unit tests without running scenarios. CI adds dry-run smoke checks
and functional checks inside restricted disposable containers on an ephemeral
hosted runner. It never runs scenario actions directly on the runner host.
These tests do not establish agent detection efficacy.

For the dedicated Azure registry, see [deployment instructions](docs/publication.md).
GitHub remains private; the released image's code and filesystem are public.

## AKS validation status

The dedicated AKS lab and separately installed Cortex agent are healthy. The
qualification controls produced local security events without weakening isolation,
adding custom rules, or changing the tenant policy. Console issue titles, node and
timestamps are screenshot-confirmed; individual tenant issue IDs were not supplied.
Prevention must still be tested separately under a lab-only policy.
Follow [the validation checklist and results](docs/validation.md). Do not advertise
malware/escape coverage or make the source public without that review and approval.
