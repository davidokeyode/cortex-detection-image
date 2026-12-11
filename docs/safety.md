# Safety boundaries

- Lab-only, disposable containers. No execution on a production or shared host.
- No external network traffic, arbitrary destinations, arbitrary commands, exposed
  ports, actual passwords, credential dumps, service-account tokens, host mounts,
  host namespaces, Docker socket, or privileged mode.
- Use `--network none`, dropped capabilities, no-new-privileges, read-only root,
  bounded `/tmp`, and CPU/memory/PID limits as shown in the README.
- The root-requiring test is not a privilege-escalation or escape test. It requires
  an explicit root UID inside the container and still forbids capabilities.
- The image's `/etc/shadow` contains only two locked synthetic accounts. The action
  refuses a symlink, an oversized file, or content different from that fixture.
  Mounts overriding the credential file or project directory are rejected.
- The shell action never reads commands from its connection. The CGI handler
  ignores all request input and runs only a fixed command.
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
