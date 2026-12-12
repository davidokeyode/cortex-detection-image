"""Fixed, container-local actions. Run only through the consent-gated runner."""

import http.client
import hashlib
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from runner import APP, PreflightError, catalog, preflight

ROOT = APP.parent
LOOPBACK = "127.0.0.1"
MARKER = b"cortex-detection-image-loopback\n"
ELF_MARKER = b"cortex-detection-image-benign-elf\n"
ELF_PATH = ROOT / "fixtures" / "elf-marker"
SANITY_PATH = ROOT / "fixtures" / "c01_report_ptkutkyuqwertyuiopasdfghjklzxcvbnm1234567890"


def shell_command(port):
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Invalid local receiver port.")
    return [
        "/bin/bash", "--noprofile", "--norc", "-c",
        f"exec 0<>/dev/tcp/127.0.0.1/{port}; exec 1>&0 2>&0; "
        "printf '%s\\n' 'cortex-detection-image-loopback'",
    ]


def loopback_shell():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((LOOPBACK, 0))
        listener.listen(1)
        listener.settimeout(4)
        with subprocess.Popen(shell_command(listener.getsockname()[1]), stderr=subprocess.PIPE) as child:
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(4)
                    received = bytearray()
                    while len(received) <= len(MARKER):
                        chunk = connection.recv(len(MARKER) + 1 - len(received))
                        if not chunk:
                            break
                        received.extend(chunk)
                    if bytes(received) != MARKER:
                        raise RuntimeError("The local receiver did not receive exactly the fixed marker.")
                _, errors = child.communicate(timeout=4)
                if child.returncode != 0:
                    raise RuntimeError(f"Fixed shell exited with {child.returncode}: {errors.decode().strip()}")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
    print("Fixed marker received on loopback; no commands accepted.")


def lighttpd_config(port, scratch):
    return "\n".join([
        'server.modules = ( "mod_cgi" )',
        'server.bind = "127.0.0.1"',
        f"server.port = {port}",
        f'server.document-root = "{ROOT / "www"}"',
        f'server.pid-file = "{scratch / "lighttpd.pid"}"',
        f'server.errorlog = "{scratch / "lighttpd.log"}"',
        'cgi.assign = ( ".sh" => "/bin/sh" )',
        'server.network-backend = "write"',
        'server.max-connections = 4',
        "",
    ])


def web_response(path, marker):
    with tempfile.TemporaryDirectory(prefix="cortex-detection-image-", dir="/tmp") as directory:
        scratch = Path(directory)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind((LOOPBACK, 0))
            port = reservation.getsockname()[1]
        config = scratch / "lighttpd.conf"
        config.write_text(lighttpd_config(port, scratch), encoding="utf-8")
        with subprocess.Popen(["/usr/sbin/lighttpd", "-D", "-f", str(config)]) as server:
            try:
                deadline = time.monotonic() + 4
                while True:
                    if server.poll() is not None:
                        raise RuntimeError(f"Local web service exited with {server.returncode}.")
                    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=2)
                    try:
                        connection.request("GET", path)
                        response = connection.getresponse()
                        body = response.read(4097)
                        if response.status != 200 or len(body) > 4096 or marker not in body:
                            raise RuntimeError(f"Unexpected local CGI response: HTTP {response.status}.")
                        break
                    except ConnectionRefusedError:
                        if time.monotonic() >= deadline:
                            raise RuntimeError("Local web service did not become ready.") from None
                        time.sleep(0.05)
                    finally:
                        connection.close()
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait()
    return body


def web_child():
    web_response("/probe.sh", b"cortex-detection-image-cgi")
    print("Fixed local CGI request completed; no request input executed.")


def validate_shadow(actual, expected):
    if actual != expected or not actual or any(
        line.split(":")[1] != "!" for line in actual.decode("ascii").splitlines()
    ):
        raise RuntimeError("Credential file is not the exact locked-account fixture; refusing access.")


def shadow_bytes():
    source = Path("/etc/shadow")
    if source.is_symlink() or source.stat().st_size > 1024:
        raise RuntimeError("Unexpected credential-file metadata; refusing access.")
    expected = (ROOT / "fixtures" / "shadow.synthetic").read_bytes()
    validate_shadow(source.read_bytes(), expected)
    return expected


def synthetic_credentials():
    expected = shadow_bytes()
    with tempfile.TemporaryDirectory(prefix="cortex-detection-image-", dir="/tmp") as directory:
        destination = Path(directory) / "shadow-copy"
        subprocess.run(["/bin/cp", "--", "/etc/shadow", str(destination)], check=True, timeout=4)
        validate_shadow(destination.read_bytes(), expected)
    print("Locked-account fixture copied and removed; contents not logged.")


def web_synthetic_credentials():
    expected = shadow_bytes()
    received = web_response("/synthetic-shadow.sh", expected)
    validate_shadow(received, expected)
    print("Web-server child read only verified locked synthetic accounts over loopback; contents not logged. "
          "Correlate the run with an independent Cortex security event.")


def validate_elf(data):
    if (not 64 <= len(data) <= 65536 or data[:6] != b"\x7fELF\x02\x01"
            or data[18:20] != b"\x3e\x00" or ELF_MARKER not in data):
        raise RuntimeError("The image-owned benign amd64 ELF fixture is invalid.")


def elf_bytes():
    with ELF_PATH.open("rb") as fixture:
        data = fixture.read(65537)
    validate_elf(data)
    return data


def elf_execution():
    data = elf_bytes()
    result = subprocess.run([str(ELF_PATH)], capture_output=True, check=True, timeout=4)
    if result.stdout != ELF_MARKER or result.stderr:
        raise RuntimeError("The benign ELF fixture produced an unexpected response.")
    print(f"Benign ELF executed; sha256={hashlib.sha256(data).hexdigest()}. "
          "This is an examination control, not a malware verdict.")


def agent_report_sanity():
    if SANITY_PATH.read_bytes() != elf_bytes():
        raise RuntimeError("The reporting sanity executable is not the exact benign ELF fixture.")
    # Keep the Bash parent alive for event attribution; do not exec the last child.
    result = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-c",
         f'{SANITY_PATH}; status=$?; sleep 2; exit "$status"'],
        capture_output=True, check=True, timeout=8,
    )
    if result.stdout != ELF_MARKER or result.stderr:
        raise RuntimeError("The reporting sanity fixture produced an unexpected response.")
    print("Built-in C01 reporting sanity action completed using a benign executable. "
          "This is a synthetic pipeline check, not a malware verdict; correlate agent and cloud evidence.")


def elf_write():
    data = elf_bytes()
    with tempfile.TemporaryDirectory(prefix="cortex-detection-image-", dir="/tmp") as directory:
        destination = Path(directory) / "benign-control.elf"
        destination.write_bytes(data)
        if destination.read_bytes() != data:
            raise RuntimeError("The written benign ELF fixture changed.")
    print(f"Benign .elf file written and removed without execution; sha256={hashlib.sha256(data).hexdigest()}. "
          "No malware verdict is asserted.")


def webshell_file():
    expected = (ROOT / "fixtures" / "inert-webshell.txt").read_bytes()
    if not expected.startswith(b'<?php\nexit("cortex-detection-image-inert-php\\n");\n'):
        raise RuntimeError("The PHP fixture must unconditionally exit before its inert signature.")
    received = web_response("/inert-php.sh", b"cortex-detection-image-inert-php")
    if received != expected:
        raise RuntimeError("The loopback download was not the exact inert PHP fixture.")
    with tempfile.TemporaryDirectory(prefix="cortex-detection-image-", dir="/tmp") as directory:
        destination = Path(directory) / "inert-webshell.php"
        destination.write_bytes(received)
        if destination.read_bytes() != expected:
            raise RuntimeError("The inert PHP fixture changed after being written.")
    print("Inert PHP downloaded from loopback, written and removed; never executed or served as PHP. "
          "File-threat detection remains unverified.")


def container_init_namespaces():
    command = Path("/proc/1/cmdline").read_bytes().split(b"\0")
    if command[:3] != [b"python3", b"-I", str(APP / "runner.py").encode()]:
        raise RuntimeError("PID 1 is not this image's runner; refusing the namespace probe.")
    namespaces = {}
    for name in ("mnt", "uts", "ipc", "net", "pid"):
        own = Path(f"/proc/self/ns/{name}").stat().st_ino
        target = Path(f"/proc/1/ns/{name}").stat().st_ino
        if own != target:
            raise RuntimeError("PID 1 has a different namespace; host namespace access is forbidden.")
        namespaces[name] = own
    return namespaces


def escape_nsenter():
    before = container_init_namespaces()
    result = subprocess.run(
        ["/usr/bin/nsenter", "--target", "1", "--mount", "--uts", "--ipc", "--net", "--pid", "--", "/bin/true"],
        capture_output=True, timeout=4, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    if result.returncode != 1 or b"Operation not permitted" not in result.stderr:
        raise RuntimeError(f"Expected an OS permission denial, not status {result.returncode}: "
                           f"{result.stderr.decode(errors='replace').strip()}")
    if container_init_namespaces() != before:
        raise RuntimeError("Namespace identities changed during the denied probe.")
    print("Namespace-entry attempt denied by OS/runtime; container namespace identities unchanged. "
          "No host access attempted. OS denial is NOT Cortex prevention evidence.")


ACTIONS = {
    "web-synthetic-credentials": web_synthetic_credentials,
    "agent-report-sanity": agent_report_sanity,
    "loopback-shell": loopback_shell,
    "web-child": web_child,
    "synthetic-credentials": synthetic_credentials,
    "elf-execution": elf_execution,
    "elf-write": elf_write,
    "webshell-file": webshell_file,
    "escape-nsenter": escape_nsenter,
}


if __name__ == "__main__":
    # No arbitrary action, path, host, port, command, or shell input is accepted.
    if len(sys.argv) != 2 or sys.argv[1] not in ACTIONS:
        print("ERROR: invoke a catalog scenario through the runner.", file=sys.stderr)
        sys.exit(2)
    try:
        preflight(catalog()[sys.argv[1]])
        ACTIONS[sys.argv[1]]()
    except (PreflightError, OSError, RuntimeError, subprocess.SubprocessError, http.client.HTTPException) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(4)
