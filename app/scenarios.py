"""Fixed, container-local actions. Run only through the consent-gated runner."""

import http.client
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


def web_child():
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
                        connection.request("GET", "/probe.sh")
                        response = connection.getresponse()
                        body = response.read(4097)
                        if response.status != 200 or len(body) > 4096 or b"cortex-detection-image-cgi" not in body:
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
    print("Fixed local CGI request completed; no request input executed.")


def validate_shadow(actual, expected):
    if actual != expected or not actual or any(
        line.split(":")[1] != "!" for line in actual.decode("ascii").splitlines()
    ):
        raise RuntimeError("Credential file is not the exact locked-account fixture; refusing access.")


def synthetic_credentials():
    source = Path("/etc/shadow")
    if source.is_symlink() or source.stat().st_size > 1024:
        raise RuntimeError("Unexpected credential-file metadata; refusing access.")
    expected = (ROOT / "fixtures" / "shadow.synthetic").read_bytes()
    validate_shadow(source.read_bytes(), expected)
    with tempfile.TemporaryDirectory(prefix="cortex-detection-image-", dir="/tmp") as directory:
        destination = Path(directory) / "shadow-copy"
        subprocess.run(["/bin/cp", "--", str(source), str(destination)], check=True, timeout=4)
        validate_shadow(destination.read_bytes(), expected)
    print("Locked-account fixture copied and removed; contents not logged.")


ACTIONS = {
    "loopback-shell": loopback_shell,
    "web-child": web_child,
    "synthetic-credentials": synthetic_credentials,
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
