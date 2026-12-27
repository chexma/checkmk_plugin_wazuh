#!/usr/bin/env bash
# Wazuh 4.14 test cluster (master + worker, no indexer) with agents.
# Runs on the Docker host. State goes to temp/wazuh4-test/, which git ignores.
#
#   wazuh4.sh up             network, master, worker
#   wazuh4.sh agents N       enroll and start N agents (wazuh4-agent-1..N)
#   wazuh4.sh api PATH       GET PATH as API user 'monitoring'
#   wazuh4.sh request METHOD PATH [JSON]
#   wazuh4.sh connect NAME   attach the Checkmk container NAME to the network
#   wazuh4.sh down           remove this script's containers, volumes, network
set -euo pipefail

VERSION="${WAZUH_VERSION:-4.14.12}"
NET=wazuh4-test
MASTER=wazuh4-master
WORKER=wazuh4-worker
STATE="$(cd "$(dirname "$0")/../.." && pwd)/temp/wazuh4-test"

# shellcheck source=guard.sh
source "$(dirname "$0")/guard.sh"

password() { # NAME -> prints it, creates it on first use
    local file="$STATE/pw-$1"
    [[ -s "$file" ]] || (umask 077 && printf 'Aa1.%s' "$(openssl rand -hex 12)" >"$file")
    cat "$file"
}

make_conf() { # NAME TYPE: the image's configuration with the cluster switched on
    docker run --rm --entrypoint cat "wazuh/wazuh-manager:$VERSION" /var/ossec/etc/ossec.conf |
        python3 -Ic '
import re, sys
name, kind, key, master = sys.argv[1:]
block = f"""<cluster>
    <name>wazuh</name>
    <node_name>{name}</node_name>
    <node_type>{kind}</node_type>
    <key>{key}</key>
    <port>1516</port>
    <bind_addr>0.0.0.0</bind_addr>
    <nodes><node>{master}</node></nodes>
    <hidden>no</hidden>
    <disabled>no</disabled>
  </cluster>"""
conf, count = re.subn(r"<cluster>.*?</cluster>", block, sys.stdin.read(), flags=re.S)
assert count == 1, count
# The CVE feed takes several GB per node within a minute
conf, count = re.subn(
    r"(<vulnerability-detection>\s*<enabled>)yes", r"\1no", conf)
assert count == 1, count
sys.stdout.write(conf)' "$1" "$2" "$(cat "$STATE/cluster-key")" "$MASTER" >"$STATE/$1.conf"
}

start_node() { # NAME TYPE
    make_conf "$1" "$2"
    docker run -d --name "$1" --hostname "$1" --network "$NET" --memory 3g \
        -e API_USERNAME=monitoring -e API_PASSWORD="$(password api)" \
        -v "$STATE/$1.conf:/wazuh-config-mount/etc/ossec.conf:ro" \
        "wazuh/wazuh-manager:$VERSION" >/dev/null
}

# curl inside the master, password and token via stdin so they stay out of ps
api() { # METHOD PATH [JSON]
    local token
    token=$(printf 'user = "monitoring:%s"\n' "$(password api)" | docker exec -i "$MASTER" \
        curl -sk -K - -X POST "https://localhost:55000/security/user/authenticate?raw=true")
    printf 'header = "Authorization: Bearer %s"\n' "$token" | docker exec -i "$MASTER" \
        curl -sk -K - -X "$1" "https://localhost:55000$2" -H 'Content-Type: application/json' \
        ${3:+-d "$3"}
}

case "${1:-}" in
up)
    require_space
    require_no_other_cluster wazuh5
    mkdir -p "$STATE"
    [[ -s "$STATE/cluster-key" ]] || openssl rand -hex 16 | tr -d '\n' >"$STATE/cluster-key"
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
    start_node "$MASTER" master
    start_node "$WORKER" worker
    start_watchdog wazuh4
    ;;
agents)
    for _ in $(seq 60); do api GET / 2>/dev/null | grep -q api_version && break; sleep 2; done
    for i in $(seq 1 "$2"); do
        docker run -d --name "wazuh4-agent-$i" --hostname "wazuh4-agent-$i" --network "$NET" \
            --memory 512m -e WAZUH_MANAGER_SERVER="$MASTER" -e WAZUH_AGENT_NAME="web_$i.example" \
            "wazuh/wazuh-agent:${AGENT_VERSION:-$VERSION}" >/dev/null
    done
    ;;
api) api GET "$2" ;;
request) api "$2" "$3" "${4:-}" ;;
connect) docker network connect "$NET" "$2" ;;
down)
    docker ps -aq --filter "name=^wazuh4-(master|worker|agent-[0-9]+)$" | xargs -r docker rm -fv
    for c in $(docker network inspect "$NET" -f '{{range .Containers}}{{.Name}} {{end}}'); do
        docker network disconnect "$NET" "$c"
    done
    docker network rm "$NET"
    ;;
*) sed -n '2,12p' "$0"; exit 2 ;;
esac
