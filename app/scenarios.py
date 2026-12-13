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
ELF_MARKER = b"cortex-detection-image-benign-elf\n"
ELF_PATH = ROOT / "fixtures" / "elf-marker"
SANITY_PATH = ROOT / "fixtures" / "c01_report_ptkutkyuqwertyuiopasdfghjklzxcvbnm1234567890"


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


ACTIONS = {
    "web-synthetic-credentials": web_synthetic_credentials,
    "agent-report-sanity": agent_report_sanity,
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
