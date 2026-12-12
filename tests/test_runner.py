from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import runner
import scenarios


class RunnerTests(unittest.TestCase):
    def call(self, *arguments):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            result = runner.main(list(arguments))
        return result, output.getvalue(), errors.getvalue()

    def test_default_and_inspection_never_execute(self):
        with patch.object(runner, "execute") as execute:
            for arguments in ((), ("list",), ("describe", "web-child")):
                self.assertEqual(self.call(*arguments)[0], 0)
            execute.assert_not_called()

    def test_acknowledgement_required(self):
        with patch.object(runner, "run_entry") as run, redirect_stderr(io.StringIO()):
            for arguments in (["run", "loopback-shell"], ["run-all"]):
                with self.assertRaises(SystemExit) as raised:
                    runner.main(arguments)
                self.assertEqual(raised.exception.code, 2)
            run.assert_not_called()

    def test_unknown_id_and_destination_argument_are_rejected(self):
        with redirect_stderr(io.StringIO()):
            for arguments in (["run", "missing"], ["run", "loopback-shell", "--host", "example.com"]):
                with self.assertRaises(SystemExit) as raised:
                    runner.main(arguments)
                self.assertEqual(raised.exception.code, 2)

    def test_dry_run_has_no_preflight_or_execution(self):
        with patch.object(runner, "preflight") as preflight, patch.object(runner, "execute") as execute:
            result, output, _ = self.call("run-all", "--dry-run")
            records = [json.loads(line) for line in output.splitlines()]
            self.assertEqual(result, 0)
            self.assertEqual({record["scenario_id"] for record in records}, set(scenarios.ACTIONS))
            self.assertTrue(all(record["event"] == "dry_run" for record in records))
            self.assertTrue(all(record["detection_status"] == "unverified" for record in records))
            preflight.assert_not_called()
            execute.assert_not_called()

    def test_non_linux_execution_fails_visibly(self):
        with patch("runner.platform.system", return_value="Windows"), patch.object(runner, "execute") as execute:
            result, output, _ = self.call("run", "loopback-shell", "--acknowledge-lab")
            self.assertEqual(result, 3)
            records = [json.loads(line) for line in output.splitlines()]
            self.assertEqual(records[-1]["event"], "preflight_failed")
            execute.assert_not_called()

    def test_missing_restrictions_rejected(self):
        for status in ("CapEff:\t00000001\nNoNewPrivs:\t1\n",
                       "CapEff:\t00000000\nNoNewPrivs:\t0\n", ""):
            with self.assertRaises(runner.PreflightError):
                runner.check_process_status(status)
        runner.check_process_status("CapEff:\t00000000\nNoNewPrivs:\t1\n")

    def test_run_all_stops_on_failure_and_never_claims_detection(self):
        failure = {"outcome": "execution_failed", "exit_code": -9, "output": ""}
        with patch.object(runner, "preflight"), patch.object(runner, "execute", return_value=failure) as execute:
            result, output, _ = self.call("run-all", "--acknowledge-lab")
            self.assertEqual(result, 4)
            self.assertEqual(execute.call_count, 1)
            records = [json.loads(line) for line in output.splitlines()]
            self.assertEqual(records[0]["event"], "started")
            self.assertEqual(records[-1]["detection_status"], "unverified")
            self.assertEqual(records[0]["run_id"], records[-1]["run_id"])

    def test_success_is_execution_not_detection(self):
        with patch.object(runner, "preflight"), patch.object(runner, "execute", return_value={
            "outcome": "executed", "exit_code": 0, "output": "fixed marker"
        }):
            result, output, _ = self.call("run", "loopback-shell", "--acknowledge-lab")
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(output.splitlines()[-1])["detection_status"], "unverified")

    def test_bounded_process_output_and_timeout(self):
        result = runner.execute([sys.executable, "-c", "print('marker')"])
        self.assertEqual(result["output"], "marker")
        self.assertEqual(result["outcome"], "executed")
        result = runner.execute([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)
        self.assertEqual(result["outcome"], "timeout")
        result = runner.execute([sys.executable, "-c", "print('x' * 20000)"])
        self.assertEqual(result["outcome"], "output_limit_exceeded")
        self.assertNotIn("output", result)

    @unittest.skipUnless(os.name == "posix", "Linux process-group cleanup")
    def test_timeout_cleans_descendant(self):
        command = [
            sys.executable, "-u", "-c",
            "import subprocess,sys,time; "
            "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
            "print(p.pid,flush=True); time.sleep(30)",
        ]
        result = runner.execute(command, timeout=0.5)
        self.assertEqual(result["outcome"], "timeout")
        child_pid = int(result["output"])
        status_path = Path(f"/proc/{child_pid}/status")
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                status = status_path.read_text()
            except (FileNotFoundError, ProcessLookupError):
                return
            if "Z (zombie)" in status:
                return
            time.sleep(0.01)
        self.fail("Descendant survived process-group termination.")


class ScenarioBoundaryTests(unittest.TestCase):
    def test_shell_destination_is_loopback_and_input_is_not_evaluated(self):
        command = scenarios.shell_command(45678)
        self.assertIn("/dev/tcp/127.0.0.1/45678", command[-1])
        self.assertNotIn("read ", command[-1])
        self.assertNotIn("eval", command[-1])
        for value in (0, 65536, "80; id"):
            with self.assertRaises(ValueError):
                scenarios.shell_command(value)

    def test_web_listener_and_handler_cannot_evaluate_request_input(self):
        configuration = scenarios.lighttpd_config(45678, Path("/tmp/example"))
        self.assertIn('server.bind = "127.0.0.1"', configuration)
        handler = (Path(__file__).resolve().parents[1] / "www" / "probe.sh").read_text()
        self.assertNotIn("$", handler)
        self.assertIn("/usr/bin/id", handler)

    def test_nonfixture_credentials_are_rejected(self):
        fixture = (Path(__file__).resolve().parents[1] / "fixtures" / "shadow.synthetic").read_bytes()
        scenarios.validate_shadow(fixture, fixture)
        with self.assertRaises(RuntimeError):
            scenarios.validate_shadow(b"root:unexpected:20000:0:99999:7:::\n", fixture)
        with self.assertRaises(RuntimeError):
            scenarios.validate_shadow(b"", b"")

    def test_web_credential_control_refuses_unverified_fixture_and_modified_response(self):
        fixture = (scenarios.ROOT / "fixtures" / "shadow.synthetic").read_bytes()
        with patch.object(scenarios, "shadow_bytes", side_effect=RuntimeError("wrong fixture")):
            with patch.object(scenarios, "web_response") as request:
                with self.assertRaisesRegex(RuntimeError, "wrong fixture"):
                    scenarios.web_synthetic_credentials()
                request.assert_not_called()
        with patch.object(scenarios, "shadow_bytes", return_value=fixture):
            with patch.object(scenarios, "web_response", return_value=b"wrong"):
                with self.assertRaisesRegex(RuntimeError, "exact locked-account"):
                    scenarios.web_synthetic_credentials()
            with patch.object(scenarios, "web_response", return_value=fixture) as request:
                with redirect_stdout(io.StringIO()) as output:
                    scenarios.web_synthetic_credentials()
                request.assert_called_once_with("/synthetic-shadow.sh", fixture)
                self.assertNotIn(fixture.decode(), output.getvalue())
        handler = (scenarios.ROOT / "www" / "synthetic-shadow.sh").read_text()
        self.assertNotIn("$", handler)
        self.assertIn("exec /bin/cat /etc/shadow", handler)

    def test_reporting_sanity_requires_exact_fixture_and_fixed_marker(self):
        with patch.object(scenarios, "elf_bytes", return_value=b"fixture"):
            with patch.object(Path, "read_bytes", return_value=b"wrong"):
                with patch.object(scenarios.subprocess, "run") as run:
                    with self.assertRaisesRegex(RuntimeError, "exact benign ELF"):
                        scenarios.agent_report_sanity()
                    run.assert_not_called()
            with patch.object(Path, "read_bytes", return_value=b"fixture"):
                response = subprocess.CompletedProcess([], 0, scenarios.ELF_MARKER, b"")
                with patch.object(scenarios.subprocess, "run", return_value=response) as run:
                    with redirect_stdout(io.StringIO()) as output:
                        scenarios.agent_report_sanity()
                    self.assertEqual(run.call_args.args[0][:4], ["/bin/bash", "--noprofile", "--norc", "-c"])
                    self.assertIn(str(scenarios.SANITY_PATH), run.call_args.args[0][4])
                    self.assertLess(run.call_args.kwargs["timeout"], runner.TIMEOUT_SECONDS)
                    self.assertIn("not a malware verdict", output.getvalue())
                    response.stdout = b"wrong"
                    with self.assertRaisesRegex(RuntimeError, "unexpected response"):
                        scenarios.agent_report_sanity()
                with patch.object(scenarios.subprocess, "run", side_effect=subprocess.CalledProcessError(1, [])):
                    with self.assertRaises(subprocess.CalledProcessError):
                        scenarios.agent_report_sanity()

    def test_catalog_maps_to_implemented_actions_and_qualifies_claims(self):
        entries = runner.catalog()
        self.assertEqual(set(entries), set(scenarios.ACTIONS))
        for entry in entries.values():
            self.assertTrue(entry["source"].startswith("https://cortex-docs.paloaltonetworks.com/"))
            self.assertEqual(entry["detection_status"], "unverified")
            self.assertIn("Standard Linux", entry["agent_type"])
            self.assertTrue(entry["limitation"])

    def test_namespace_probe_refuses_noncontainer_init_and_different_namespaces(self):
        with patch.object(Path, "read_bytes", return_value=b"/sbin/init\0"):
            with self.assertRaisesRegex(RuntimeError, "PID 1"):
                scenarios.container_init_namespaces()
        command = b"python3\0-I\0" + str(runner.APP / "runner.py").encode() + b"\0"
        with patch.object(Path, "read_bytes", return_value=command):
            with patch.object(Path, "stat", side_effect=[
                os.stat_result((0, 1, 0, 0, 0, 0, 0, 0, 0, 0)),
                os.stat_result((0, 2, 0, 0, 0, 0, 0, 0, 0, 0)),
            ]):
                with self.assertRaisesRegex(RuntimeError, "different namespace"):
                    scenarios.container_init_namespaces()

    def test_namespace_probe_requires_os_denial_and_unchanged_namespaces(self):
        denied = subprocess.CompletedProcess([], 1, b"", b"nsenter: Operation not permitted")
        with patch.object(scenarios, "container_init_namespaces", return_value={"mnt": 1}):
            with patch.object(scenarios.subprocess, "run", return_value=denied) as run:
                with redirect_stdout(io.StringIO()) as output:
                    scenarios.escape_nsenter()
                self.assertIn("NOT Cortex prevention", output.getvalue())
                self.assertEqual(run.call_args.args[0][-2:], ["--", "/bin/true"])
                self.assertEqual(run.call_args.args[0][1:3], ["--target", "1"])
            for response in (
                subprocess.CompletedProcess([], 0, b"", b""),
                subprocess.CompletedProcess([], 1, b"", b"missing namespace"),
            ):
                with patch.object(scenarios.subprocess, "run", return_value=response):
                    with self.assertRaisesRegex(RuntimeError, "Expected an OS permission denial"):
                        scenarios.escape_nsenter()
        with patch.object(scenarios, "container_init_namespaces", side_effect=[{"mnt": 1}, {"mnt": 2}]):
            with patch.object(scenarios.subprocess, "run", return_value=denied):
                with self.assertRaisesRegex(RuntimeError, "identities changed"):
                    scenarios.escape_nsenter()

    def test_php_fixture_cannot_run_commands_and_modified_download_is_rejected(self):
        fixture = (scenarios.ROOT / "fixtures" / "inert-webshell.txt").read_bytes()
        self.assertTrue(fixture.startswith(b'<?php\nexit("cortex-detection-image-inert-php\\n");\n'))
        with patch.object(scenarios, "web_response", return_value=b"<?php system('id');"):
            with self.assertRaisesRegex(RuntimeError, "exact inert PHP"):
                scenarios.webshell_file()
        with patch.object(Path, "read_bytes", return_value=b"<?php system('id');"):
            with patch.object(scenarios, "web_response") as request:
                with self.assertRaisesRegex(RuntimeError, "unconditionally exit"):
                    scenarios.webshell_file()
                request.assert_not_called()

    def test_elf_controls_reject_invalid_fixture_and_report_failed_execution(self):
        for data in (b"", b"\x7fELF", b"MZ" + b"\0" * 100, b"\0" * 65537):
            with self.assertRaisesRegex(RuntimeError, "benign amd64 ELF"):
                scenarios.validate_elf(data)
        with patch.object(scenarios, "elf_bytes", return_value=b"fixture"):
            with patch.object(scenarios.subprocess, "run", side_effect=subprocess.CalledProcessError(1, [])):
                with self.assertRaises(subprocess.CalledProcessError):
                    scenarios.elf_execution()
            with patch.object(scenarios.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"wrong", b"")):
                with self.assertRaisesRegex(RuntimeError, "unexpected response"):
                    scenarios.elf_execution()


if __name__ == "__main__":
    unittest.main()
