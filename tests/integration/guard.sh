# Sourced by wazuh4.sh and wazuh5.sh: protects the host's disk. A full disk
# makes Docker Desktop read-only for every container on the machine.
MIN_START_GB=7
MIN_RUN_GB=5

free_gb() { df -Pk "$HOME" | awk 'NR == 2 { print int($4 / 1024 / 1024) }'; }

require_space() {
    local free
    free=$(free_gb)
    ((free >= MIN_START_GB)) || {
        echo "only $free GB free on the host, $MIN_START_GB GB needed" >&2
        exit 1
    }
}

require_no_other_cluster() { # OTHER PREFIX: both at once need about 9 GB of memory
    [[ -z "${WAZUH_ALLOW_BOTH:-}" ]] || return 0
    [[ -z $(docker ps -q --filter "name=^$1-") ]] || {
        echo "$1 is still running, stop it first ($1.sh down)" >&2
        exit 1
    }
}

start_watchdog() { # PREFIX: kill this cluster when the disk runs low
    (
        while sleep 3 && ids=$(docker ps -q --filter "name=^$1-(master|worker|indexer|agent-[0-9]+)$") && [[ -n "$ids" ]]; do
            if (($(free_gb) < MIN_RUN_GB)); then
                # shellcheck disable=SC2086
                docker kill $ids
                echo "$(date) watchdog: less than $MIN_RUN_GB GB free, killed $1"
                break
            fi
        done
    ) >>"$STATE/watchdog.log" 2>&1 </dev/null &
    disown
}
