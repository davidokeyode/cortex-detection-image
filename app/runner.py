"""A bounded, explicitly opt-in Cortex Linux capability simulation runner."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import tempfile
import uuid

APP = Path(__file__).resolve().parent
TIMEOUT_SECONDS = 15
OUTPUT_LIMIT = 16384


class PreflightError(Exception):
    pass


def catalog():
    entries = json.loads((APP / "catalog.json").read_text(encoding="utf-8"))
    return {entry["id"]: entry for entry in entries}


def emit(event, scenario_id, run_id, **fields):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "event": event,
        "run_id": run_id,
        "scenario_id": scenario_id,
        "detection_status": "unverified",
        **fields,
    }
    print(json.dumps(record, sort_keys=True), flush=True)


def check_process_status(text):
    values = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
    if int(values.get("CapEff", "-1").strip(), 16) != 0:
        raise PreflightError("Drop all Linux capabilities (--cap-drop ALL).")
    if values.get("NoNewPrivs", "").strip() != "1":
        raise PreflightError("Set no-new-privileges before running scenarios.")


def check_user(entry, euid):
    if entry["root_required"] and euid != 0:
        raise PreflightError("This scenario requires explicit container UID 0, not privileged mode.")
    if entry.get("non_root_required") and euid == 0:
        raise PreflightError("This scenario must run as a non-root UID.")


def preflight(entry):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise PreflightError("Scenario execution requires the linux/amd64 image.")
    if APP != Path("/opt/cortex-detection-image/app"):
        raise PreflightError("Do not run scenarios directly on a host; use the image.")
    if not Path("/opt/cortex-detection-image/.image-marker").is_file():
        raise PreflightError("The image marker is missing.")
    if Path("/var/run/docker.sock").exists():
        raise PreflightError("A mounted Docker socket is forbidden.")
    if Path("/var/run/secrets/kubernetes.io/serviceaccount/token").exists():
        raise PreflightError("Disable Kubernetes service-account token automount.")
    mountpoints = [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    for mountpoint in mountpoints:
        if mountpoint != "/" and any(
            target == mountpoint or target.startswith(mountpoint.rstrip("/") + "/")
            for target in ("/etc/shadow", "/opt/cortex-detection-image")
        ):
            raise PreflightError(f"A mount overrides image-owned test files: {mountpoint}")
    if not os.statvfs("/").f_flag & os.ST_RDONLY:
        raise PreflightError("Use a read-only root filesystem and writable /tmp tmpfs.")
    check_process_status(Path("/proc/self/status").read_text(encoding="utf-8"))
    check_user(entry, os.geteuid())
    for executable in entry["required_executables"]:
        if not Path(executable).is_file():
            raise PreflightError(f"Required executable is absent: {executable}")


def stop_group(process):
    # Children remain in this session, even when their immediate parent has exited.
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif process.poll() is None:
        process.kill()
    process.wait()


def execute(command, timeout=TIMEOUT_SECONDS):
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env={**os.environ, "BASH_ENV": "", "ENV": ""} if os.name == "nt" else {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": "/tmp",
                "TMPDIR": "/tmp",
                "LANG": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            stop_group(process)
        output.seek(0)
        content = output.read(OUTPUT_LIMIT + 1)
        if len(content) > OUTPUT_LIMIT:
            return {"outcome": "output_limit_exceeded", "exit_code": process.returncode}
        return {
            "outcome": "timeout" if timed_out else ("executed" if process.returncode == 0 else "execution_failed"),
            "exit_code": process.returncode,
            "output": content.decode("utf-8", errors="replace").strip(),
        }


def run_entry(entry, dry_run=False, allow_vendor_download=False):
    run_id = str(uuid.uuid4())
    timeout = entry.get("timeout_seconds", TIMEOUT_SECONDS)
    if dry_run:
        emit("dry_run", entry["id"], run_id, action=entry["action"], policy=entry["policy"],
             root_required=entry["root_required"], timeout_seconds=timeout,
             test_kind=entry["test_kind"])
        return 0
    emit("started", entry["id"], run_id, module=entry["module"], action=entry["action"],
         test_kind=entry["test_kind"])
    try:
        if entry.get("requires_vendor_download") and not allow_vendor_download:
            raise PreflightError("This action also requires explicit vendor-download consent.")
        preflight(entry)
        command = [sys.executable, "-E", "-s", str(APP / "scenarios.py"), entry["id"]]
        if entry.get("requires_vendor_download"):
            command.append("--allow-vendor-download")
        result = execute(command, timeout=timeout)
    except PreflightError as error:
        emit("preflight_failed", entry["id"], run_id, test_kind=entry["test_kind"], error=str(error))
        return 3
    except OSError as error:
        emit("runner_error", entry["id"], run_id, test_kind=entry["test_kind"], error=str(error))
        return 4
    emit("finished", entry["id"], run_id, test_kind=entry["test_kind"], **result)
    print(f"{entry['id']}: {result['outcome']}; Cortex detection UNVERIFIED.", file=sys.stderr)
    return 0 if result["outcome"] == "executed" else 4


def menu(entries):
    if not sys.stdin.isatty():
        print("ERROR: menu needs a terminal; use list, describe, or run.", file=sys.stderr)
        return 2
    items = list(entries.values())
    for number, entry in enumerate(items, 1):
        print(f"{number}. {entry['title']} [detection unverified]")
    choice = input("Choose one scenario, or q to quit: ").strip()
    if choice.lower() == "q":
        return 0
    if not choice.isdecimal() or not 1 <= int(choice) <= len(items):
        print("ERROR: invalid selection.", file=sys.stderr)
        return 2
    entry = items[int(choice) - 1]
    print(json.dumps(entry, indent=2))
    if input("Type LAB to acknowledge isolated lab execution: ").strip() != "LAB":
        print("Cancelled; no scenario executed.", file=sys.stderr)
        return 2
    allow_download = False
    if entry.get("requires_vendor_download"):
        allow_download = input("Type DOWNLOAD to allow the fixed Palo Alto HTTPS test-file download: ").strip() == "DOWNLOAD"
        if not allow_download:
            print("Cancelled; no download or scenario executed.", file=sys.stderr)
            return 2
    return run_entry(entry, allow_vendor_download=allow_download)


def main(argv=None):
    entries = catalog()
    parser = argparse.ArgumentParser(
        description="Cortex Linux capability simulations. Detection-unverified preview; isolated labs only."
    )
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("list", help="List scenarios without running them.")
    describe = subparsers.add_parser("describe", help="Show evidence and prerequisites.")
    describe.add_argument("id", choices=entries)
    subparsers.add_parser("menu", help="Interactive, explicitly opt-in terminal menu.")
    for name in ("run", "run-all"):
        command = subparsers.add_parser(name)
        if name == "run":
            command.add_argument("id", choices=entries)
        command.add_argument("--acknowledge-lab", action="store_true")
        command.add_argument("--allow-vendor-download", action="store_true",
                             help="Allow only the fixed Palo Alto HTTPS test-file download; requires scoped lab egress.")
        command.add_argument("--dry-run", action="store_true", help="Describe actions only; no preflight or execution.")
    arguments = parser.parse_args(argv)
    if arguments.command is None:
        parser.print_help()
        return 0
    if arguments.command == "list":
        for entry in entries.values():
            print(f"{entry['id']:24} {entry['module']} [{entry['test_kind']}; detection unverified]")
        return 0
    if arguments.command == "describe":
        print(json.dumps(entries[arguments.id], indent=2))
        return 0
    if arguments.command == "menu":
        return menu(entries)
    if not arguments.dry_run and not arguments.acknowledge_lab:
        parser.error("Execution requires --acknowledge-lab and an isolated disposable container.")
    selected = [entries[arguments.id]] if arguments.command == "run" else list(entries.values())
    if (not arguments.dry_run and not arguments.allow_vendor_download
            and any(entry.get("requires_vendor_download") for entry in selected)):
        parser.error("The vendor-file action requires --allow-vendor-download and scoped vendor-only HTTPS egress.")
    for entry in selected:
        result = run_entry(entry, arguments.dry_run, arguments.allow_vendor_download)
        if result:
            return result
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (EOFError, KeyboardInterrupt):
        print("ERROR: interrupted; no detection result can be inferred.", file=sys.stderr)
        sys.exit(130)
    except (OSError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(5)
