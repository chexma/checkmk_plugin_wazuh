#!/usr/bin/env bash
# Wazuh 5.0 test cluster (master + worker) with agents, optionally an indexer.
# Runs on the Docker host. State (certificates, passwords) goes to
# temp/wazuh5-test/, which git ignores.
#
#   wazuh5.sh up             certificates, network, master, worker
#   wazuh5.sh agents N       enroll and start N agents (wazuh5-agent-1..N)
#   wazuh5.sh indexer        start an indexer, without internet access
#   wazuh5.sh detection      switch on vulnerability detection: 13 minutes, up to 20 GB
#   wazuh5.sh search METHOD PATH [JSON]   request to the indexer as admin
#   wazuh5.sh api PATH       GET PATH as API user 'wazuh'
#   wazuh5.sh request METHOD PATH [JSON]
#   wazuh5.sh connect NAME   attach the Checkmk container NAME to the network
#   wazuh5.sh down           remove this script's containers, volumes, network
set -euo pipefail

VERSION="${WAZUH_VERSION:-5.0.0}"
NET=wazuh5-test
MASTER=wazuh5-master
WORKER=wazuh5-worker
STATE="$(cd "$(dirname "$0")/../.." && pwd)/temp/wazuh5-test"
CERTS="$STATE/certs"
# Without internet access: the image already contains the CVE and rule data
INDEXER=wazuh5-indexer
INDEXER_NET=wazuh5-internal

# shellcheck source=guard.sh
source "$(dirname "$0")/guard.sh"

password() { # NAME -> prints it, creates it on first use
    local file="$STATE/pw-$1"
    [[ -s "$file" ]] || (umask 077 && printf 'Aa1.%s' "$(openssl rand -hex 12)" >"$file")
    cat "$file"
}

make_certs() {
    [[ -f "$CERTS/root-ca.pem" ]] && return
    mkdir -p "$CERTS"
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=wazuh5-test-ca" \
        -keyout "$STATE/ca-key" -out "$CERTS/root-ca.pem" 2>/dev/null
    cp "$CERTS/root-ca.pem" "$CERTS/indexer-ca.pem"
    local node cert
    for node in "$MASTER" "$WORKER"; do
        mkdir -p "$CERTS/$node"
        for cert in remoted apid; do
            openssl req -newkey rsa:2048 -nodes -subj "/CN=$node" \
                -keyout "$CERTS/$node/$cert-key.pem" -out "$STATE/csr" 2>/dev/null
            openssl x509 -req -in "$STATE/csr" -CA "$CERTS/root-ca.pem" -CAkey "$STATE/ca-key" \
                -CAcreateserial -days "${CERT_DAYS:-365}" -out "$CERTS/$node/$cert.pem" \
                -extfile <(printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\n' "$node") 2>/dev/null
        done
    done
}

start_node() { # NAME TYPE
    local dst=/etc/wazuh-manager/certs
    # The manager refuses certificates that do not belong to root:wazuh-manager
    # (gid 101), which a bind mount cannot provide on Docker Desktop.
    docker run --rm --user 0 --entrypoint sh -v "$CERTS:/src:ro" -v "$1-certs:/dst" -v "$1-ca:/ca" \
        "wazuh/wazuh-manager:$VERSION" -c "cp /src/*.pem /src/$1/*.pem /dst/ && cp /src/root-ca.pem /ca/ &&
            chown -R 0:101 /dst && chmod 750 /dst && chmod 640 /dst/*.pem &&
            chown -R 0:0 /ca && chmod 700 /ca && chmod 644 /ca/*.pem"
    # The manager builds a CVE database of 9 GB, see 'detection'
    docker run --rm --entrypoint cat "wazuh/wazuh-manager:$VERSION" \
        /etc/wazuh-manager/wazuh-manager.conf |
        python3 -Ic 'import re, sys
conf, count = re.subn(r"(<vulnerability-detection>\s*<enabled>)yes", r"\1no", sys.stdin.read())
assert count == 1, count
sys.stdout.write(conf)' >"$STATE/$1.conf"
    docker run -d --name "$1" --hostname "$1" --network "$NET" --memory 2g \
        -v "$STATE/$1.conf:/wazuh-config-mount/etc/wazuh-manager.conf:ro" \
        -e WAZUH_NODE_NAME="$1" -e WAZUH_NODE_TYPE="$2" \
        -e WAZUH_CLUSTER_NODES="$MASTER" -e WAZUH_CLUSTER_KEY="$(cat "$STATE/cluster-key")" \
        -e WAZUH_INDEXER_HOSTS=wazuh5-indexer:9200 \
        -e WAZUH_INDEXER_MANAGER_PASSWORD="$(password indexer)" \
        -e WAZUH_MANAGER_API_PASSWORD="$(password api)" \
        -e WAZUH_MANAGER_WUI_PASSWORD="$(password wui)" \
        -v "$1-certs:$dst" -v "$1-ca:/etc/wazuh-manager/ca" \
        "wazuh/wazuh-manager:$VERSION" >/dev/null
}

# curl inside the master, password and token via stdin so they stay out of ps
api() { # METHOD PATH [JSON]
    local token
    token=$(printf 'user = "wazuh:%s"\n' "$(password api)" | docker exec -i "$MASTER" \
        curl -sk -K - -X POST "https://localhost:55000/security/user/authenticate?raw=true")
    printf 'header = "Authorization: Bearer %s"\n' "$token" | docker exec -i "$MASTER" \
        curl -sk -K - -X "$1" "https://localhost:55000$2" -H 'Content-Type: application/json' \
        ${3:+-d "$3"}
}

start_indexer() {
    local name dst=/usr/share/wazuh-indexer/config/certs image="wazuh/wazuh-indexer:$VERSION"
    mkdir -p "$CERTS/$INDEXER"
    cp "$CERTS/root-ca.pem" "$CERTS/$INDEXER/"
    for name in indexer admin; do
        openssl req -newkey rsa:2048 -nodes -subj "/O=Test/CN=$name" \
            -keyout "$CERTS/$INDEXER/$name-key.pem" -out "$STATE/csr" 2>/dev/null
        openssl x509 -req -in "$STATE/csr" -CA "$CERTS/root-ca.pem" -CAkey "$STATE/ca-key" \
            -CAcreateserial -days 365 -out "$CERTS/$INDEXER/$name.pem" \
            -extfile <(printf 'subjectAltName=DNS:%s,DNS:localhost\n' "$INDEXER") 2>/dev/null
    done
    docker run --rm --user 0 --entrypoint sh -v "$CERTS/$INDEXER:/src:ro" -v "$INDEXER-certs:/dst" "$image" \
        -c 'cp /src/*.pem /dst/ && chown -R root:wazuh-indexer /dst && chmod 750 /dst && chmod 640 /dst/*'
    docker network inspect "$INDEXER_NET" >/dev/null 2>&1 ||
        docker network create --internal "$INDEXER_NET" >/dev/null
    docker run -d --name "$INDEXER" --hostname "$INDEXER" --network "$INDEXER_NET" --memory 3g \
        --ulimit memlock=-1:-1 --ulimit nofile=65536:65536 -e OPENSEARCH_JAVA_OPTS="-Xms1g -Xmx1g" \
        -e WAZUH_INDEXER_ADMIN_PASSWORD="$(password indexer-admin)" \
        -e WAZUH_INDEXER_KIBANASERVER_PASSWORD="$(password indexer-admin)" \
        -e WAZUH_INDEXER_MANAGER_PASSWORD="$(password indexer)" \
        -v "$INDEXER-certs:$dst" "$image" >/dev/null
    for name in "$MASTER" "$WORKER"; do docker network connect "$INDEXER_NET" "$name"; done
    for _ in $(seq 30); do
        docker exec "$INDEXER" curl -sk -m 5 https://localhost:9200 2>/dev/null | grep -q initialized && break
        sleep 2
    done
    docker exec "$INDEXER" bash /securityadmin.sh | tail -1
}

start_detection() {
    (($(free_gb) >= 25)) || { echo "25 GB of free space needed" >&2; exit 1; }
    docker update --memory 5g --memory-swap 5g "$MASTER" >/dev/null
    docker exec -u 0 "$MASTER" sh -c '
        sed -i "/<vulnerability-detection>/,/<\/vulnerability-detection>/s#<enabled>no#<enabled>yes#" \
            /etc/wazuh-manager/wazuh-manager.conf &&
            /var/wazuh-manager/bin/wazuh-manager-control restart' | tail -1
    echo "ready when the log says 'CVE feed fully loaded'"
}

search() { # METHOD PATH [JSON]
    printf 'user = "admin:%s"\n' "$(password indexer-admin)" | docker exec -i "$INDEXER" \
        curl -sk -K - -X "$1" "https://localhost:9200$2" -H 'Content-Type: application/json' \
        ${3:+-d "$3"}
}

case "${1:-}" in
up)
    require_space
    require_no_other_cluster wazuh4
    mkdir -p "$STATE"
    [[ -s "$STATE/cluster-key" ]] || openssl rand -hex 16 | tr -d '\n' >"$STATE/cluster-key"
    make_certs
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
    start_node "$MASTER" master
    start_node "$WORKER" worker
    start_watchdog wazuh5
    ;;
agents)
    for _ in $(seq 60); do api GET / 2>/dev/null | grep -q api_version && break; sleep 2; done
    for i in $(seq 1 "$2"); do
        token=$(api POST /agents/enrollment-tokens "{\"address\": \"$MASTER\", \"embed_ca\": true}" |
            sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
        [[ -n "$token" ]] || { echo "no enrollment token" >&2; exit 1; }
        docker run -d --name "wazuh5-agent-$i" --hostname "wazuh5-agent-$i" --network "$NET" \
            --memory 512m -e WAZUH_ENROLLMENT_TOKEN="$token" -e WAZUH_AGENT_NAME="web_$i.example" \
            "wazuh/wazuh-agent:$VERSION" >/dev/null
    done
    ;;
indexer) require_space && start_indexer ;;
detection) start_detection ;;
search) search "$2" "$3" "${4:-}" ;;
api) api GET "$2" ;;
request) api "$2" "$3" "${4:-}" ;;
connect) docker network connect "$NET" "$2" ;;
down)
    docker ps -aq --filter "name=^wazuh5-(master|worker|indexer|agent-[0-9]+)$" | xargs -r docker rm -fv
    for net in "$NET" "$INDEXER_NET"; do
        docker network inspect "$net" >/dev/null 2>&1 || continue
        for c in $(docker network inspect "$net" -f '{{range .Containers}}{{.Name}} {{end}}'); do
            docker network disconnect "$net" "$c"
        done
        docker network rm "$net"
    done
    for volume in "$MASTER-certs" "$WORKER-certs" "$MASTER-ca" "$WORKER-ca" "$INDEXER-certs"; do
        docker volume rm "$volume" 2>/dev/null || true
    done
    ;;
*) sed -n '2,16p' "$0"; exit 2 ;;
esac
