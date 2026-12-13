# Safety boundaries

- Lab-only, disposable containers. No execution on a production or shared host.
- No arbitrary destinations, arbitrary commands, exposed
  ports, actual passwords, credential dumps, service-account tokens, host mounts,
  host namespaces, Docker socket, or privileged mode.
- Use `--network none`, dropped capabilities, no-new-privileges, read-only root,
  bounded `/tmp`, and CPU/memory/PID limits as shown in the README.
- The portable Kubernetes manifest applies default-deny ingress/egress to its
  two offline Jobs. A CNI enforcing standard Kubernetes NetworkPolicy is
  required; the manifests do not use cloud-specific node access or APIs.
- The only external-network exception is `vendor-elf-onwrite`, in its own
  opt-in manifest and namespace. Its pod may reach only DNS and public TCP 443;
  the downloader itself enforces the single fixed Palo Alto test URL.
  TLS certificate validation stays enabled; environment proxies and all
  redirects are rejected. No tenant data, credentials or files are uploaded.
  See [the exact constraints](vendor-elf.md); never give the offline Jobs egress.
- The vendor supplies a fresh test file from its service; explicit permission
  to redistribute that fixture in the public image has not been established,
  so the image never contains it.
- The vendor response is capped at 1 MiB, must be an amd64 ELF, is written by a
  non-root, capability-free process with mode 0600 to private scratch, and is
  never executed. The runner refuses UID 0 for this action.
  It is removed after observation. Interrupted writes are visible failures,
  not automatic proof of prevention. Vendor samples are not redistributed.
- The web-server credential control requires explicit UID 0 inside the container
  and still forbids capabilities. It never accesses the host.
- The image's `/etc/shadow` contains only two locked synthetic accounts. The action
  refuses a symlink, an oversized file, or content different from that fixture.
  Mounts overriding the credential file or project directory are rejected.
- The CGI handler ignores all request input and runs only a fixed command.
- The positive web-credential handler reads only the verified image-owned locked
  account fixture. The response stays on loopback and is checked without logging
  its contents. It accepts no file path or command parameters.
- The ELF program is original benign code that only prints a marker. It executes
  only from the read-only image.
- The reporting sanity control uses an exact copy of that ELF under the diagnostic
  basename recognized by installed content. It does not create or modify an agent
  rule, and is not represented as malware detection.
- No PHP fixture, namespace probe or unqualified experimental implementation is
  included in the release. Experiments stay on a separate archived source branch.
- Offline controls have a 15-second parent timeout; the vendor download/write
  action has a 90-second parent timeout and 30-second observation. Process groups are cleaned up;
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
