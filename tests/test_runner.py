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
            for arguments in ((), ("list",), ("describe", "web-synthetic-credentials")):
                self.assertEqual(self.call(*arguments)[0], 0)
            execute.assert_not_called()

    def test_acknowledgement_required(self):
        with patch.object(runner, "run_entry") as run, redirect_stderr(io.StringIO()):
            for arguments in (["run", "agent-report-sanity"], ["run-all"]):
                with self.assertRaises(SystemExit) as raised:
                    runner.main(arguments)
                self.assertEqual(raised.exception.code, 2)
            run.assert_not_called()

    def test_unknown_id_and_destination_argument_are_rejected(self):
        with redirect_stderr(io.StringIO()):
            for arguments in (["run", "missing"], ["run", "agent-report-sanity", "--host", "example.com"]):
                with self.assertRaises(SystemExit) as raised:
                    runner.main(arguments)
                self.assertEqual(raised.exception.code, 2)

    def test_experiments_are_not_exposed_by_any_release_entrypoint(self):
        retired = ("loopback-shell", "web-child", "synthetic-credentials",
                   "elf-execution", "elf-write", "webshell-file", "escape-nsenter")
        with patch.object(runner, "run_entry") as run, redirect_stderr(io.StringIO()):
            for scenario in retired:
                for arguments in (["describe", scenario], ["run", scenario, "--dry-run"]):
                    with self.assertRaises(SystemExit) as raised:
                        runner.main(arguments)
                    self.assertEqual(raised.exception.code, 2)
                child = subprocess.run([sys.executable, str(runner.APP / "scenarios.py"), scenario],
                                       capture_output=True, text=True, timeout=5)
                self.assertEqual(child.returncode, 2)
                self.assertIn("invoke a catalog scenario", child.stderr)
            run.assert_not_called()
        listed = {line.split()[0] for line in self.call("list")[1].splitlines()}
        self.assertTrue(listed.isdisjoint(retired))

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
            result, output, _ = self.call("run", "agent-report-sanity", "--acknowledge-lab")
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
            result, output, _ = self.call("run", "agent-report-sanity", "--acknowledge-lab")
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
    def test_web_listener_and_handler_cannot_evaluate_request_input(self):
        configuration = scenarios.lighttpd_config(45678, Path("/tmp/example"))
        self.assertIn('server.bind = "127.0.0.1"', configuration)
        handler = (Path(__file__).resolve().parents[1] / "www" / "synthetic-shadow.sh").read_text()
        self.assertNotIn("$", handler)
        self.assertIn("exec /bin/cat /etc/shadow", handler)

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
            self.assertIn(entry["validation"]["cloud_issue"], ("operator-confirmed", "screenshot-confirmed"))
            self.assertTrue(entry["validation"]["observed_issue_title"])
            self.assertTrue(entry["validation"]["observed_rule_id"])

    def test_sanity_elf_validation_rejects_invalid_fixture(self):
        for data in (b"", b"\x7fELF", b"MZ" + b"\0" * 100, b"\0" * 65537):
            with self.assertRaisesRegex(RuntimeError, "benign amd64 ELF"):
                scenarios.validate_elf(data)


if __name__ == "__main__":
    unittest.main()
