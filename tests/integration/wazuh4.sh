#!/usr/bin/env bash
# Wazuh 4.14 test cluster (master + worker) with agents, optionally an indexer.
# Runs on the Docker host. State goes to temp/wazuh4-test/, which git ignores.
#
#   wazuh4.sh up             network, master, worker
#                            WAZUH_DETECTION=1: with vulnerability detection, the master
#                            downloads the CVE database, see CLAUDE.local.md
#   wazuh4.sh agents N       enroll and start N agents (wazuh4-agent-1..N)
#   wazuh4.sh indexer        start an indexer, without internet access
#   wazuh4.sh search METHOD PATH [JSON]   request to the indexer as admin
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
CERTS="$STATE/certs"
INDEXER=wazuh4-indexer
INDEXER_NET=wazuh4-internal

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
name, kind, key, master, detection = sys.argv[1:]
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
# The CVE database takes many GB per node
conf, count = re.subn(
    r"(<vulnerability-detection>\s*<enabled>)yes", r"\1" + detection, conf)
assert count == 1, count
conf, count = re.subn(r"https://0\.0\.0\.0:9200", "https://wazuh4-indexer:9200", conf)
assert count == 1, count
sys.stdout.write(conf)' "$1" "$2" "$(cat "$STATE/cluster-key")" "$MASTER" \
        "$([[ -n "${WAZUH_DETECTION:-}" && "$2" == master ]] && echo yes || echo no)" >"$STATE/$1.conf"
}

make_certs() { # with the names that the image of the indexer expects
    [[ -f "$CERTS/root-ca.pem" ]] && return
    mkdir -p "$CERTS"
    local name base="/C=US/L=California/O=Wazuh/OU=Wazuh"
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=wazuh4-test-ca" \
        -keyout "$STATE/ca-key" -out "$CERTS/root-ca.pem" 2>/dev/null
    for name in demo.indexer:indexer admin:admin filebeat:filebeat; do
        openssl req -newkey rsa:2048 -nodes -subj "$base/CN=${name%:*}" \
            -keyout "$CERTS/${name#*:}-key.pem" -out "$STATE/csr" 2>/dev/null
        openssl x509 -req -in "$STATE/csr" -CA "$CERTS/root-ca.pem" -CAkey "$STATE/ca-key" \
            -CAcreateserial -days 365 -out "$CERTS/${name#*:}.pem" \
            -extfile <(printf 'subjectAltName=DNS:%s,DNS:localhost\n' "$INDEXER") 2>/dev/null
    done
    chmod 644 "$CERTS"/*
}

start_indexer() {
    docker network inspect "$INDEXER_NET" >/dev/null 2>&1 ||
        docker network create --internal "$INDEXER_NET" >/dev/null
    docker run -d --name "$INDEXER" --hostname "$INDEXER" --network "$INDEXER_NET" --memory 3g \
        --ulimit memlock=-1:-1 --ulimit nofile=65536:65536 -e OPENSEARCH_JAVA_OPTS="-Xms1g -Xmx1g" \
        -v "$CERTS:/usr/share/wazuh-indexer/config/certs:ro" \
        "wazuh/wazuh-indexer:$VERSION" >/dev/null
    local name
    for name in "$MASTER" "$WORKER"; do docker network connect "$INDEXER_NET" "$name"; done
    for _ in $(seq 30); do
        search GET / 2>/dev/null | grep -qE "initialized|cluster_name" && break
        sleep 2
    done
    # shellcheck disable=SC2016
    docker exec -e JAVA_HOME=/usr/share/wazuh-indexer/jdk "$INDEXER" bash -c '
        cd /usr/share/wazuh-indexer && plugins/opensearch-security/tools/securityadmin.sh \
            -cd config/opensearch-security -nhnv -icl -h localhost -p 9200 -cacert config/certs/root-ca.pem \
            -cert config/certs/admin.pem -key config/certs/admin-key.pem' | tail -1
}

search() { # METHOD PATH [JSON]; admin:admin is the default of the image
    docker exec "$INDEXER" curl -sk -u admin:admin -X "$1" "https://localhost:9200$2" \
        -H 'Content-Type: application/json' ${3:+-d "$3"}
}

start_node() { # NAME TYPE
    make_conf "$1" "$2"
    docker run -d --name "$1" --hostname "$1" --network "$NET" --memory 3g \
        -e API_USERNAME=monitoring -e API_PASSWORD="$(password api)" \
        -e INDEXER_URL="https://$INDEXER:9200" -e INDEXER_USERNAME=admin -e INDEXER_PASSWORD=admin \
        -e FILEBEAT_SSL_VERIFICATION_MODE=full \
        -e SSL_CERTIFICATE_AUTHORITIES=/etc/filebeat/certs/root-ca.pem \
        -e SSL_CERTIFICATE=/etc/filebeat/certs/filebeat.pem \
        -e SSL_KEY=/etc/filebeat/certs/filebeat-key.pem -v "$CERTS:/etc/filebeat/certs:ro" \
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
    make_certs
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
indexer) require_space && start_indexer ;;
search) search "$2" "$3" "${4:-}" ;;
api) api GET "$2" ;;
request) api "$2" "$3" "${4:-}" ;;
connect) docker network connect "$NET" "$2" ;;
down)
    docker ps -aq --filter "name=^wazuh4-(master|worker|indexer|agent-[0-9]+)$" | xargs -r docker rm -fv
    for net in "$NET" "$INDEXER_NET"; do
        docker network inspect "$net" >/dev/null 2>&1 || continue
        for c in $(docker network inspect "$net" -f '{{range .Containers}}{{.Name}} {{end}}'); do
            docker network disconnect "$net" "$c"
        done
        docker network rm "$net"
    done
    ;;
*) sed -n '2,16p' "$0"; exit 2 ;;
esac
