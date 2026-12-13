import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("aks_deployment", Path(__file__).resolve().parents[1] / "run.py")
deployment = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(deployment)


class DeploymentTests(unittest.TestCase):
    def test_missing_consent_never_contacts_cluster(self):
        for flag in ("--acknowledge-lab", "--allow-vendor-download", "--allow-node-hardening"):
            flags = {"--acknowledge-lab", "--allow-vendor-download", "--allow-node-hardening"} - {flag}
            with self.subTest(flag=flag), patch.object(deployment, "run") as run:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    deployment.main(["--resource-group", "lab", "--cluster", "lab", *sorted(flags)])
                self.assertEqual(error.exception.code, 2)
                run.assert_not_called()

    def test_manifest_stays_suspended_and_isolates_vendor_exception(self):
        resources = deployment.manifest("cortex-tests-unit", "node-unit", "35.204.106.198")
        jobs = [r for r in resources if r["kind"] == "Job"]
        self.assertEqual(len(jobs), 3)
        for job in jobs:
            self.assertTrue(job["spec"]["suspend"])
            self.assertEqual(job["metadata"]["namespace"], "cortex-tests-unit")
            pod = job["spec"]["template"]["spec"]
            self.assertEqual(pod["nodeSelector"]["kubernetes.io/hostname"], "node-unit")
            self.assertFalse(pod["automountServiceAccountToken"])
            self.assertEqual("hostAliases" in pod, job["metadata"]["name"] == "vendor-elf-onwrite")
        policy = deployment.vendor_policy("cortex-tests-unit", "35.204.106.198")["spec"]
        self.assertEqual(policy["podSelector"]["matchLabels"]["scenario"], "vendor-elf-onwrite")
        self.assertEqual(policy["egress"], [{"to": [{"ipBlock": {"cidr": "35.204.106.198/32"}}],
                                            "ports": [{"port": 443, "protocol": "TCP"}]}])
        with self.assertRaises(RuntimeError):
            deployment.vendor_policy("cortex-tests-unit", "127.0.0.1")

    def test_dns_rejects_mixed_public_and_private_answers(self):
        records = [(None, None, None, None, (ip, 443)) for ip in ("35.204.106.198", "10.0.0.1")]
        with patch.object(deployment.socket, "getaddrinfo", return_value=records):
            with self.assertRaisesRegex(RuntimeError, "public IPv4"):
                deployment.resolve_vendor()

    def test_deny_all_accepts_api_omissions_but_rejects_allow_rules(self):
        spec = {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}
        self.assertTrue(deployment.deny_all_spec(spec))
        self.assertTrue(deployment.deny_all_spec({**spec, "ingress": [], "egress": []}))
        self.assertFalse(deployment.deny_all_spec({**spec, "egress": [{}]}))
        self.assertFalse(deployment.deny_all_spec({**spec, "ingress": [{}]}))
        self.assertFalse(deployment.deny_all_spec({**spec, "policyTypes": ["Ingress"]}))
        self.assertFalse(deployment.deny_all_spec({**spec, "podSelector": {"matchLabels": {"app": "other"}}}))

    def test_node_hardening_cannot_target_another_cluster_scope(self):
        provider = ("azure:///subscriptions/sub/resourceGroups/nodes/providers/"
                    "Microsoft.Compute/virtualMachineScaleSets/pool/virtualMachines/0")
        self.assertEqual(deployment.vmss_id(provider, "sub", "nodes"), provider.removeprefix("azure://"))
        for subscription, group in (("other", "nodes"), ("sub", "other")):
            with self.subTest(subscription=subscription, group=group), self.assertRaises(RuntimeError):
                deployment.vmss_id(provider, subscription, group)

    def test_restarted_or_wrong_image_container_is_not_released(self):
        pod = {
            "metadata": {"name": "pod", "namespace": "lab", "uid": "uid",
                         "labels": {"scenario": "agent-report-sanity"}},
            "spec": {"containers": [{"image": "image@sha256:" + "a" * 64}]},
            "status": {"phase": "Running", "containerStatuses": [{
                "name": "scenario", "containerID": "containerd://" + "b" * 64,
                "imageID": "image@sha256:" + "a" * 64, "restartCount": 0,
            }]},
        }
        self.assertEqual(deployment.target_identity(pod)["container_id"], "b" * 64)
        for field, value in (("restartCount", 1), ("imageID", "image@sha256:" + "c" * 64)):
            changed = copy.deepcopy(pod)
            changed["status"]["containerStatuses"][0][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                deployment.target_identity(changed)

    def test_failed_isolation_never_opens_gate_or_network(self):
        lab = deployment.Lab({}, "lab")
        with patch.object(lab, "verify", side_effect=RuntimeError("unsafe")):
            with patch.object(lab, "apply") as apply, patch.object(lab, "kube") as kube:
                with self.assertRaisesRegex(RuntimeError, "unsafe"):
                    lab.run_one({"scenario": "vendor-elf-onwrite"})
                apply.assert_not_called()
                kube.assert_not_called()

    def test_vendor_policy_failure_still_removes_exception(self):
        lab = deployment.Lab({}, "lab")
        lab.vendor_ip = "35.204.106.198"
        with patch.object(lab, "verify"), patch.object(lab, "apply", side_effect=RuntimeError("API error")):
            with patch.object(lab, "kube") as kube:
                with self.assertRaisesRegex(RuntimeError, "API error"):
                    lab.run_one({"scenario": "vendor-elf-onwrite"})
                kube.assert_called_once_with("delete", "networkpolicy", "temporary-vendor-download",
                                             "-n", "lab", "--ignore-not-found", "--wait=true")

    def test_cleanup_refuses_replaced_namespace_and_uses_uid_precondition(self):
        lab = deployment.Lab({}, "lab")
        lab.namespace_uid = "owned"
        current = {"metadata": {"uid": "replacement", "labels": {"app.kubernetes.io/instance": "lab"}}}
        with patch.object(lab, "get", return_value=current), patch.object(lab, "kube") as kube:
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                lab.cleanup()
            kube.assert_not_called()
            current["metadata"]["uid"] = "owned"
            with contextlib.redirect_stdout(io.StringIO()):
                lab.cleanup()
            deletion = kube.call_args_list[0]
            self.assertEqual(json.loads(deletion.kwargs["input_text"])["preconditions"], {"uid": "owned"})


if __name__ == "__main__":
    unittest.main()
