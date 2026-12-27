#!/usr/bin/env bash
# Record the API responses the special agent uses as test fixtures.
#   record.sh wazuh4|wazuh5
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cluster="$1"
out="$here/../fixtures/v${cluster#wazuh}"
mkdir -p "$out"
m="$cluster-master" w="$cluster-worker"
save() { # FILE PATH
    "$here/$cluster.sh" api "$2" | python3 -Ic \
        'import json,sys; json.dump(json.load(sys.stdin), sys.stdout, indent=1, sort_keys=True); print()' \
        >"$out/$1.json"
}
save info /
save cluster_status /cluster/status
save local_info /cluster/local/info
save healthcheck /cluster/healthcheck
save agents_summary /agents/summary/status
save agents '/agents?limit=500'
save outdated /agents/outdated
for node in "$m" "$w"; do
    n="${node#*-}"
    save "${n}_info" "/cluster/$node/info"
    save "${n}_status" "/cluster/$node/status"
    save "${n}_daemons" "/cluster/$node/daemons/stats"
    save "${n}_logs" "/cluster/$node/logs/summary"
    [[ "$cluster" == wazuh4 ]] || save "${n}_tls" "/cluster/$node/daemons/remoted/tls"
done
if [[ "$cluster" == wazuh4 ]]; then
    save manager_info /manager/info
    save manager_status /manager/status
    save manager_daemons /manager/daemons/stats
    save manager_logs /manager/logs/summary
    save rules '/rules?limit=1'
    save decoders '/decoders?limit=1'
    save tasks /tasks/status
    save sca_001 /sca/001
    save syscheck_001 /syscheck/001/last_scan
fi
