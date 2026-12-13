"""Run the three qualified controls once on a dedicated Ubuntu AKS/Cilium lab."""

import argparse
import base64
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
VENDOR_HOST = "wildfire.paloaltonetworks.com"
SCENARIOS = ("vendor-elf-onwrite", "web-synthetic-credentials", "agent-report-sanity")

GATE = r'''
import json, os, pathlib, sys, time
scenario = sys.argv[1]
if scenario not in ("vendor-elf-onwrite", "web-synthetic-credentials", "agent-report-sanity"):
    raise SystemExit("Unknown scenario")
print(json.dumps({"event": "awaiting_isolation_verification", "scenario": scenario}), flush=True)
deadline = time.monotonic() + 600
while not pathlib.Path("/tmp/allow-start").exists():
    if time.monotonic() >= deadline:
        raise SystemExit("Closed isolation gate timed out; no test executed")
    time.sleep(.25)
args = ["python3", "-I", "/opt/cortex-detection-image/app/runner.py",
        "run", scenario, "--acknowledge-lab"]
if scenario == "vendor-elf-onwrite":
    args.append("--allow-vendor-download")
os.execvp("python3", args)
'''

VERIFY = r'''
import json, os, pathlib
p = pathlib.Path
def require(value, message):
    if not value:
        raise SystemExit(message)
s = dict(line.split(":", 1) for line in p("/proc/self/status").read_text().splitlines() if ":" in line)
require(int(s["CapEff"].strip(), 16) == 0, "Capabilities are not empty")
require(s["NoNewPrivs"].strip() == "1" and s["Seccomp"].strip() == "2", "Process isolation missing")
require(os.statvfs("/").f_flag & os.ST_RDONLY, "Root is not read-only")
flags = os.statvfs("/tmp").f_flag
required = os.ST_NOEXEC | os.ST_NOSUID | os.ST_NODEV
require(flags & required == required and not flags & os.ST_RDONLY, "Unsafe scratch mount flags")
require(not p("/var/run/secrets/kubernetes.io/serviceaccount/token").exists(), "Service-account token found")
require(not p("/var/run/docker.sock").exists(), "Docker socket found")
require(p("/sys/fs/cgroup/pids.max").read_text().strip() == "64", "PID limit missing")
require(p("/sys/fs/cgroup/memory.max").read_text().strip() == "134217728", "Memory limit differs")
quota, period = map(int, p("/sys/fs/cgroup/cpu.max").read_text().split())
require(quota > 0 and quota * 2 == period, "CPU limit differs")
mount = next(line for line in p("/proc/self/mountinfo").read_text().splitlines() if line.split()[4] == "/tmp")
require("size=16384k" in mount and " - tmpfs " in mount, "Scratch is not 16Mi tmpfs")
print(json.dumps({"isolation_verified": True, "pids_max": 64, "scratch": "noexec,nosuid,nodev"}))
'''

HARDENER = r'''#!/bin/sh
set -eu
python3 - <<'PY'
import base64, json, pathlib, re, socket, subprocess
payload = json.loads(base64.b64decode("__PAYLOAD__"))
def require(value, message):
    if not value:
        raise SystemExit(message)
require(socket.gethostname() == payload["node"], "Wrong node")
require(len(payload["targets"]) == 3, "Wrong target count")
for target in payload["targets"]:
    cid = target["container_id"]
    require(re.fullmatch("[a-f0-9]{64}", cid), "Invalid container ID")
    data = json.loads(subprocess.check_output(
        ["crictl", "--runtime-endpoint", "unix:///run/containerd/containerd.sock", "inspect", cid], text=True))
    labels = data["status"]["labels"]
    for key, field in (("namespace", "namespace"), ("name", "name"), ("uid", "uid")):
        require(labels["io.kubernetes.pod." + key] == target[field], "Container identity changed")
    require(data["status"]["state"] == "CONTAINER_RUNNING", "Container is not running")
    proc = pathlib.Path("/proc") / str(int(data["info"]["pid"]))
    require(b"/lab/gate.py" in (proc / "cmdline").read_bytes().split(b"\0"), "Gate is not closed")
    cgline = next(line for line in (proc / "cgroup").read_text().splitlines() if line.startswith("0::"))
    cgpath = cgline.split("::", 1)[1]
    require(cid in cgpath and target["uid"].replace("-", "_") in cgpath, "Unexpected cgroup")
    cgroup = pathlib.Path("/sys/fs/cgroup") / cgpath.lstrip("/")
    require((cgroup / "memory.max").read_text().strip() == "134217728", "Unexpected memory limit")
    require(int((cgroup / "pids.current").read_text()) < 64, "Too many processes")
    mount = next(line for line in (proc / "mountinfo").read_text().splitlines() if line.split()[4] == "/tmp")
    require(" - tmpfs " in mount and "size=16384k" in mount, "Unexpected scratch mount")
    (cgroup / "pids.max").write_text("64\n")
    subprocess.run(
        ["nsenter", f"--mount={proc}/ns/mnt", f"--pid={proc}/ns/pid", f"--root={proc}/root", "--wd=/",
         "--", "/bin/mount", "-o", "remount,bind,rw,nosuid,nodev,noexec", "/tmp"], check=True)
    mount = next(line.split() for line in (proc / "mountinfo").read_text().splitlines() if line.split()[4] == "/tmp")
    require({"rw", "nosuid", "nodev", "noexec"}.issubset(mount[5].split(",")), "Remount verification failed")
    require((cgroup / "pids.max").read_text().strip() == "64", "PID limit verification failed")
print("HARDENING_OK count=3")
PY
'''


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(program, *args, input_text=None, env=None, timeout=120):
    executable = shutil.which(program)
    require(executable, f"Missing {program}; install it before running this helper.")
    result = subprocess.run(
        [executable, *args], input=input_text, capture_output=True,
        text=True, encoding="utf-8", env=env, timeout=timeout,
    )
    if result.returncode:
        raise RuntimeError(f"{program} {args[0]} failed (exit {result.returncode}): {result.stderr.strip()}")
    return result.stdout.strip()


def resolve_vendor():
    addresses = sorted({
        row[4][0] for row in socket.getaddrinfo(VENDOR_HOST, 443, socket.AF_INET, socket.SOCK_STREAM)
    })
    require(addresses and all(ipaddress.IPv4Address(ip).is_global for ip in addresses),
            "Vendor DNS did not return only public IPv4 addresses.")
    return addresses[0]


def vmss_id(provider_id, subscription, node_resource_group):
    pattern = (r"azure://(/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/"
               r"Microsoft.Compute/virtualMachineScaleSets/[^/]+/virtualMachines/[0-9]+)")
    match = re.fullmatch(pattern, provider_id, flags=re.IGNORECASE)
    require(match and match[2].lower() == subscription.lower()
            and match[3].lower() == node_resource_group.lower(),
            "Node is not a VMSS instance in this AKS cluster's subscription and node resource group.")
    return match[1]


def manifest(namespace, node, vendor_ip):
    resources = json.loads((HERE / "cortex-tests.json").read_text(encoding="utf-8"))["items"]
    for resource in resources:
        if resource["kind"] == "Namespace":
            resource["metadata"]["name"] = namespace
            resource["metadata"]["labels"]["app.kubernetes.io/instance"] = namespace
        else:
            resource["metadata"]["namespace"] = namespace
        if resource["kind"] == "Job":
            pod = resource["spec"]["template"]["spec"]
            pod["nodeSelector"]["kubernetes.io/hostname"] = node
            if resource["metadata"]["name"] == "vendor-elf-onwrite":
                pod["hostAliases"] = [{"ip": vendor_ip, "hostnames": [VENDOR_HOST]}]
    resources.insert(2, {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "cortex-test-gate", "namespace": namespace},
        "immutable": True, "data": {"gate.py": GATE},
    })
    return resources


def vendor_policy(namespace, ip):
    require(ipaddress.IPv4Address(ip).is_global, "Vendor policy requires a public IPv4 address.")
    return {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "temporary-vendor-download", "namespace": namespace},
        "spec": {
            "podSelector": {"matchLabels": {"app": "cortex-tests", "scenario": "vendor-elf-onwrite"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": ip + "/32"}}],
                        "ports": [{"port": 443, "protocol": "TCP"}]}],
        },
    }


def target_identity(pod):
    statuses = pod["status"].get("containerStatuses", [])
    require(pod["status"]["phase"] == "Running" and len(statuses) == 1, "Test pod is not running.")
    status = statuses[0]
    cid = status.get("containerID", "")
    require(status["name"] == "scenario" and re.fullmatch(r"containerd://[a-f0-9]{64}", cid),
            "Unexpected container runtime or identity.")
    require(status.get("restartCount") == 0, "Test container restarted; refusing reuse.")
    image = pod["spec"]["containers"][0]["image"]
    require("@sha256:" in image and status["imageID"].endswith(image.split("@")[1]),
            "Running image does not match the pinned digest.")
    return {
        "namespace": pod["metadata"]["namespace"], "name": pod["metadata"]["name"],
        "uid": pod["metadata"]["uid"], "container_id": cid.split("://")[1],
        "scenario": pod["metadata"]["labels"]["scenario"],
    }


def deny_all(endpoint):
    policy = endpoint["status"]["policy"]["realized"]
    return (policy["policy-enabled"] == "both"
            and not policy.get("allowed-egress-identities")
            and not policy["l4"].get("egress"))


def deny_all_spec(spec):
    # The API omits empty ingress/egress lists when returning a deny-all policy.
    return (spec.get("podSelector") == {}
            and set(spec.get("policyTypes", [])) == {"Ingress", "Egress"}
            and spec.get("ingress", []) == [] and spec.get("egress", []) == [])


class Lab:
    def __init__(self, env, namespace):
        self.env = env
        self.namespace = namespace
        self.namespace_uid = None
        self.cilium = None

    def kube(self, *args, **kwargs):
        return command("kubectl", *args, env=self.env, **kwargs)

    def get(self, *args):
        return json.loads(self.kube("get", *args, "-o", "json"))

    def apply(self, resource):
        self.kube("apply", "-f", "-", input_text=json.dumps(resource))

    def endpoint(self, target):
        endpoints = json.loads(self.kube(
            "exec", "-n", "kube-system", self.cilium, "-c", "cilium-agent", "--",
            "cilium-dbg", "endpoint", "list", "-o", "json"))
        matches = [e for e in endpoints if e["status"]["external-identifiers"].get("pod-name")
                   == self.namespace + "/" + target["name"]]
        require(len(matches) == 1, "Could not identify the test pod's Cilium endpoint.")
        return matches[0]

    def wait_deny_all(self, target):
        deadline = time.monotonic() + 45
        while not deny_all(self.endpoint(target)):
            require(time.monotonic() < deadline, "Cilium has not realized deny-all; gate remains closed.")
            time.sleep(1)

    def verify(self, target):
        require(target_identity(self.get("pod", target["name"], "-n", self.namespace)) == target,
                "Pod or container changed; refusing to release its gate.")
        self.wait_deny_all(target)
        result = json.loads(self.kube(
            "exec", "-n", self.namespace, target["name"], "--", "python3", "-I", "-c", VERIFY))
        require(result["isolation_verified"] is True, "Isolation verification failed.")

    def run_one(self, target):
        self.verify(target)
        vendor = target["scenario"] == "vendor-elf-onwrite"
        try:
            if vendor:
                policy = vendor_policy(self.namespace, self.vendor_ip)
                self.apply(policy)
                actual = self.get("networkpolicy", policy["metadata"]["name"], "-n", self.namespace)
                require(actual["spec"] == policy["spec"], "Vendor network exception differs from the requested policy.")
                deadline = time.monotonic() + 45
                while not self.endpoint(target)["status"]["policy"]["realized"]["l4"].get("egress"):
                    require(time.monotonic() < deadline, "Vendor network exception was not realized.")
                    time.sleep(1)
            print(f"RUNNING {target['scenario']}", flush=True)
            self.kube("exec", "-n", self.namespace, target["name"], "--", "python3", "-I", "-c",
                      'from pathlib import Path; Path("/tmp/allow-start").touch(exist_ok=False)')
            deadline = time.monotonic() + 110
            while True:
                pod = self.get("pod", target["name"], "-n", self.namespace)
                require(pod["metadata"]["uid"] == target["uid"], "Pod was replaced during execution.")
                status = pod["status"]["containerStatuses"][0]
                require(status["containerID"] == "containerd://" + target["container_id"],
                        "Container was replaced during execution.")
                state = status["state"].get("terminated")
                if state:
                    break
                require(time.monotonic() < deadline, "Test completion timed out.")
                time.sleep(2)
            log = self.kube("logs", "-n", self.namespace, target["name"])
            print(log, flush=True)
            require(state["exitCode"] == 0, f"{target['scenario']} failed; detection remains unverified.")
            records = [json.loads(line) for line in log.splitlines() if line.startswith("{")]
            finished = [r for r in records if r.get("event") == "finished"
                        and r.get("scenario_id") == target["scenario"] and r.get("outcome") == "executed"]
            require(len(finished) == 1, "Exactly one successful execution record was not found.")
            print(f"EXECUTED {target['scenario']} run_id={finished[0]['run_id']} detection=unverified", flush=True)
        finally:
            if vendor:
                self.kube("delete", "networkpolicy", "temporary-vendor-download", "-n", self.namespace,
                          "--ignore-not-found", "--wait=true")

    def cleanup(self):
        if self.namespace_uid is None:
            return
        current = self.get("namespace", self.namespace)
        require(current["metadata"]["uid"] == self.namespace_uid,
                "Namespace identity changed; refusing cleanup.")
        require(current["metadata"]["labels"].get("app.kubernetes.io/instance") == self.namespace,
                "Namespace ownership changed; refusing cleanup.")
        self.kube("delete", "--raw", "/api/v1/namespaces/" + self.namespace, "-f", "-",
                  input_text=json.dumps({"apiVersion": "v1", "kind": "DeleteOptions",
                                         "preconditions": {"uid": self.namespace_uid}}))
        self.kube("wait", "--for=delete", "namespace/" + self.namespace, "--timeout=120s", timeout=150)
        print(f"CLEANED {self.namespace}", flush=True)


def run(args):
    for tool in ("az", "kubectl", "kubelogin"):
        require(shutil.which(tool), f"Missing {tool}; install it before running this helper.")
    cluster = json.loads(command(
        "az", "aks", "show", "--resource-group", args.resource_group, "--name", args.cluster,
        "--output", "json", "--only-show-errors"))
    require(cluster["networkProfile"].get("networkDataplane") == "cilium",
            "This helper supports AKS with Cilium only; no cluster settings were changed.")
    subscription = cluster["id"].split("/")[2]
    vendor_ip = resolve_vendor()
    namespace = "cortex-tests-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
    with tempfile.TemporaryDirectory(prefix="cortex-test-setup-") as temporary:
        kubeconfig = str(Path(temporary) / "kubeconfig")
        command("az", "aks", "get-credentials", "--resource-group", args.resource_group,
                "--name", args.cluster, "--subscription", subscription, "--file", kubeconfig, "--only-show-errors")
        command("kubelogin", "convert-kubeconfig", "--login", "azurecli", "--kubeconfig", kubeconfig)
        lab = Lab({**os.environ, "KUBECONFIG": kubeconfig}, namespace)
        nodes = lab.get("nodes")["items"]
        require(len(nodes) == 1, "This helper supports a single-node disposable lab only.")
        node = nodes[0]
        name = node["metadata"]["name"]
        info = node["status"]["nodeInfo"]
        require(info["architecture"] == "amd64" and info["osImage"].startswith("Ubuntu")
                and info["containerRuntimeVersion"].startswith("containerd://"),
                "Ubuntu/amd64/containerd is required; no cluster settings were changed.")
        require(not node["spec"].get("unschedulable") and any(
            c["type"] == "Ready" and c["status"] == "True" for c in node["status"]["conditions"]),
            "The lab node is not schedulable and Ready.")
        node_id = vmss_id(node["spec"]["providerID"], subscription, cluster["nodeResourceGroup"])
        cilium = [p for p in lab.get("pods", "-n", "kube-system", "-l", "k8s-app=cilium")["items"]
                  if p["spec"].get("nodeName") == name and p["status"]["phase"] == "Running"]
        require(len(cilium) == 1, "Expected one running Cilium agent on the lab node.")
        lab.cilium = cilium[0]["metadata"]["name"]
        agents = [p for p in lab.get("pods", "-n", args.agent_namespace,
                                    "-l", "app.kubernetes.io/component=realtime-protection")["items"]
                  if p["spec"].get("nodeName") == name and p["status"]["phase"] == "Running"]
        require(len(agents) == 1, "Expected one running Cortex protection pod on the lab node.")
        health = lab.kube("exec", "-n", args.agent_namespace, agents[0]["metadata"]["name"],
                          "--", "/opt/traps/bin/cytool", "health")
        require(health == "Health ok", "Cortex agent health is not OK; tests were not started.")
        print(f"CLUSTER {args.cluster} NODE {name} NAMESPACE {namespace}", flush=True)
        print(f"VENDOR_EGRESS {vendor_ip}/32 TCP 443 (vendor pod only, temporary)", flush=True)
        resources = manifest(namespace, name, vendor_ip)
        succeeded = False
        try:
            namespace_object = json.loads(lab.kube(
                "create", "-f", "-", "-o", "json", input_text=json.dumps(resources[0])))
            lab.namespace_uid = namespace_object["metadata"]["uid"]
            for resource in resources[1:]:
                lab.apply(resource)
            for scenario in SCENARIOS:
                lab.kube("patch", "job", scenario, "-n", namespace, "--type=merge",
                         "-p", '{"spec":{"suspend":false}}')
            deadline = time.monotonic() + 180
            while True:
                pods = lab.get("pods", "-n", namespace)["items"]
                require(len(pods) <= 3, "Unexpected replacement or extra pods; refusing execution.")
                require(not any(p["status"]["phase"] in ("Failed", "Succeeded") for p in pods),
                        "A gated pod exited before isolation verification.")
                if len(pods) == 3 and all(p["status"]["phase"] == "Running"
                                        and p["status"].get("containerStatuses", [{}])[0].get("containerID")
                                        for p in pods):
                    break
                require(time.monotonic() < deadline, "Gated pods did not start; check image pull and admission policy.")
                time.sleep(2)
            targets = [target_identity(p) for p in pods]
            require({t["scenario"] for t in targets} == set(SCENARIOS), "Unexpected scenario pods.")
            payload = base64.b64encode(json.dumps({"node": name, "targets": targets}).encode()).decode()
            script = Path(temporary) / "harden.sh"
            script.write_text(HARDENER.replace("__PAYLOAD__", payload), encoding="utf-8", newline="\n")
            print("HARDENING only the exact gated containers' scratch mounts and PID limits", flush=True)
            result = json.loads(command(
                "az", "vmss", "run-command", "invoke", "--ids", node_id, "--command-id", "RunShellScript",
                "--scripts", "@" + str(script), "--output", "json", "--only-show-errors", timeout=300))
            messages = "\n".join(v.get("message", "") for v in result.get("value", []))
            require("HARDENING_OK count=3" in messages, "Node hardening did not report verified success; gates remain closed.")
            for target in targets:
                lab.verify(target)
            lab.vendor_ip = vendor_ip
            for scenario in SCENARIOS:
                lab.run_one(next(t for t in targets if t["scenario"] == scenario))
            policies = lab.get("networkpolicy", "-n", namespace)["items"]
            require(len(policies) == 1 and policies[0]["metadata"]["name"] == "deny-all"
                    and deny_all_spec(policies[0]["spec"]),
                    "The original deny-all policy is not the only remaining network policy.")
            print("ALL_THREE_EXECUTED_ONCE; verify actual issues in Cortex. Execution is not detection.", flush=True)
            print(f"Results: kubectl -n {namespace} logs -l app=cortex-tests --prefix=true --tail=-1", flush=True)
            print(f"Cleanup: kubectl delete namespace {namespace}", flush=True)
            print("Completed Jobs/logs expire after one hour; the namespace remains until cleanup.", flush=True)
            succeeded = True
        finally:
            if not succeeded:
                # Never leave a partly configured test or vendor egress exception behind.
                print("SETUP_OR_TEST_FAILED; removing this run's owned namespace.", file=sys.stderr, flush=True)
                lab.cleanup()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resource-group", required=True)
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--agent-namespace", default="panw")
    parser.add_argument("--acknowledge-lab", action="store_true")
    parser.add_argument("--allow-vendor-download", action="store_true")
    parser.add_argument("--allow-node-hardening", action="store_true")
    args = parser.parse_args(argv)
    if not all((args.acknowledge_lab, args.allow_vendor_download, args.allow_node_hardening)):
        parser.error("All three opt-ins are required: --acknowledge-lab --allow-vendor-download --allow-node-hardening.")
    try:
        run(args)
    except KeyboardInterrupt:
        print("ERROR: interrupted; no detection result can be inferred.", file=sys.stderr)
        return 130
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
