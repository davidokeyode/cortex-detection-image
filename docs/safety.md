# Safety boundaries

- Lab-only, disposable containers. No execution on a production or shared host.
- No external network traffic, arbitrary destinations, arbitrary commands, exposed
  ports, actual passwords, credential dumps, service-account tokens, host mounts,
  host namespaces, Docker socket, or privileged mode.
- Use `--network none`, dropped capabilities, no-new-privileges, read-only root,
  bounded `/tmp`, and CPU/memory/PID limits as shown in the README.
- The root-requiring credential tests and namespace probe require explicit UID 0
  inside the container and still forbid capabilities. Neither accesses the host.
- The image's `/etc/shadow` contains only two locked synthetic accounts. The action
  refuses a symlink, an oversized file, or content different from that fixture.
  Mounts overriding the credential file or project directory are rejected.
- The shell action never reads commands from its connection. The CGI handler
  ignores all request input and runs only a fixed command.
- The positive web-credential handler reads only the verified image-owned locked
  account fixture. The response stays on loopback and is checked without logging
  its contents. It accepts no file path or command parameters.
- The ELF program is original benign code that only prints a marker. It executes
  only from the read-only image. Its temporary `.elf` copy is never executed.
- The reporting sanity control uses an exact copy of that ELF under the diagnostic
  basename recognized by installed content. It does not create or modify an agent
  rule, and is not represented as malware detection.
- The PHP fixture exits unconditionally before its unreachable command pattern.
  No PHP interpreter is installed. It is served only as raw bytes over loopback,
  then written outside the web root on noexec scratch, never evaluated.
- The namespace probe accepts no PID or command input. It verifies PID 1's
  command line and matching namespace identities, invokes fixed `nsenter` arguments
  with `/bin/true`, and requires an explicit OS permission denial. An unexpected
  success or other error is a failure, not evidence of Cortex behavior.
- Each scenario has a 15-second parent timeout. Process groups are cleaned up;
  helper operations also have bounded waits. Scratch directories are private.
- Dry-run only describes actions. Normal image startup only shows help.
- No health endpoint, background listener, or automatic scenario loop is started.
- A preflight failure is visible and nonzero. Do not work around it by weakening
  containment. Runtime checks are defense in depth, not a sandbox attestation.
- Cortex can terminate the runner or a whole container before a completion log is
  written. Treat a missing record as incomplete evidence, never automatic success.
- Distribute only this public test image from its dedicated public registry.
  Never add agent installers, tenant-generated YAML, API keys, or private evidence.

Operators control the runtime isolation boundary. The marker file and preflight
cannot prove a container has not been maliciously modified or started with host
networking. Follow the supported execution profile rather than relying on checks
to detect every unsafe launch configuration.
