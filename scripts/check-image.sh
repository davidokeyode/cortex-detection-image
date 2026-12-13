#!/bin/sh
set -eu
image=${1:?Usage: check-image.sh IMAGE}

docker run --rm "$image"
docker run --rm "$image" list
docker run --rm "$image" describe web-synthetic-credentials
docker run --rm "$image" run-all --dry-run
result=0
docker run --rm "$image" run agent-report-sanity || result=$?
test "$result" -eq 2
docker run --rm --network none --entrypoint python3 "$image" -I -c '
import json
from pathlib import Path
root = Path("/opt/cortex-detection-image")
catalog = json.loads((root / "app/catalog.json").read_text())
assert {entry["id"] for entry in catalog} == {"web-synthetic-credentials", "agent-report-sanity", "vendor-elf-onwrite"}
assert all(entry["validation"]["cloud_issue"] in ("operator-confirmed", "screenshot-confirmed") for entry in catalog)
for name in ("experiments", "fixtures/inert-webshell.txt", "www/probe.sh", "www/inert-php.sh"):
    assert not (root / name).exists(), name
print("PASS: released filesystem excludes experimental fixtures and catalog entries.")
'
for scenario in loopback-shell web-child synthetic-credentials elf-execution elf-write webshell-file escape-nsenter; do
    result=0
    docker run --rm --network none "$image" run "$scenario" --dry-run || result=$?
    test "$result" -eq 2
done
result=0
docker run --rm --network none "$image" run vendor-elf-onwrite --acknowledge-lab || result=$?
test "$result" -eq 2

run_scenario() {
    scenario=$1
    shift
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
        --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
        --memory 128m --cpus 0.5 --pids-limit 64 \
        "$@" "$image" run "$scenario" --acknowledge-lab
}

run_scenario agent-report-sanity
run_scenario web-synthetic-credentials --user 0:0
vendor_run() {
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
        --read-only --tmpfs "/tmp:rw,exec,size=16m" \
        --memory 128m --cpus 0.5 --pids-limit 64 \
        "$@" "$image" run vendor-elf-onwrite --acknowledge-lab --allow-vendor-download
}
result=0
vendor_run --user 0:0 || result=$?
test "$result" -eq 3
# Kubernetes emptyDir scratch is exec-capable; the non-root run must pass preflight and fail only at the blocked download.
result=0
output=$(vendor_run 2>&1) || result=$?
test "$result" -eq 4
printf '%s\n' "$output" | grep -q '"outcome": "execution_failed"'
echo 'PASS: two offline controls completed; vendor consent, non-root and no-egress failure enforced. No Cortex issue claim.'
