#!/bin/sh
set -eu
image=${1:?Usage: check-image.sh IMAGE}

docker run --rm "$image"
docker run --rm "$image" list
docker run --rm "$image" describe escape-nsenter
docker run --rm "$image" run-all --dry-run
result=0
docker run --rm "$image" run loopback-shell || result=$?
test "$result" -eq 2

run_scenario() {
    scenario=$1
    shift
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
        --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
        --memory 128m --cpus 0.5 --pids-limit 64 \
        "$@" "$image" run "$scenario" --acknowledge-lab
}

for scenario in agent-report-sanity loopback-shell web-child elf-execution elf-write webshell-file; do
    run_scenario "$scenario"
done
run_scenario synthetic-credentials --user 0:0
run_scenario web-synthetic-credentials --user 0:0
run_scenario escape-nsenter --user 0:0
echo 'PASS: nine isolated scenarios completed; this build check does not establish Cortex detection.'
