# Wazuh CheckMK Plugin

A Checkmk 2.5 special agent plugin for monitoring [Wazuh](https://wazuh.com/) SIEM/XDR 4.14 and 5.0 via the server API and, optionally, the Wazuh indexer.
The version of Wazuh is detected automatically; services and rules stay the same when Wazuh is upgraded.

Both versions are supported. Wazuh 4.14 gets corrections, new features are made for 5.x.

## Services

### Manager services

| Service | Description | Wazuh |
|---------|-------------|-------|
| **Wazuh API** | Versions; WARN if single queries failed, with the reason | 4.14, 5.0 |
| **Wazuh Manager** | Required processes | 4.14, 5.0 |
| **Wazuh Node Readiness** | Daemons that run but are not ready to process events | 5.0 |
| **Wazuh Agent TLS Certificate** | Expiry and chain of the certificate presented to agents | 5.0 |
| **Wazuh Cluster** | Cluster state, node count, synchronisation | 4.14, 5.0 |
| **Wazuh Agents** | Agents per connection state | 4.14, 5.0 |
| **Wazuh Agents Outdated** | Agents older than the manager | 4.14, 5.0 |
| **Wazuh Daemon %s** | Rates and queue usage of remoted, analysisd and wazuh-db | 4.14, 5.0 |
| **Wazuh Logs** | Errors, warnings and critical entries in the manager log | 4.14, 5.0 |
| **Wazuh Ruleset** | Number of rules and decoders | 4.14 |
| **Wazuh Tasks** | Remote upgrades of agents | 4.14 |

### Piggyback services (per agent)

| Service | Description | Wazuh |
|---------|-------------|-------|
| **Wazuh Agent** | Status, version, last keepalive; on 4.14 also whether the group configuration arrived | 4.14, 5.0 |
| **Wazuh Vulnerabilities** | Open vulnerabilities by severity, age of the oldest critical one | 4.14, 5.0, indexer |
| **Wazuh Alerts** | Critical and high alerts of the last hour | 4.14, 5.0, indexer |
| **Wazuh SCA %s** | Security Configuration Assessment per policy | 4.14; 5.0 with indexer |
| **Wazuh Syscheck** | Age of the last file integrity scan | 4.14 |

Services marked *indexer* need the option *Wazuh indexer*, see below. Wazuh 5.0 has no API for the services marked 4.14 only. After an upgrade they become stale; run a service discovery to remove them.

## Requirements

- Checkmk 2.5.0 or later
- Wazuh 4.14 or 5.0 with the server API (default port 55000)
- An API user with read access, see below
- For vulnerabilities and alerts: access to the Wazuh indexer (default port 9200) with a user of its own

## Installation

Download the latest MKP from the [Releases page](https://github.com/chexma/checkmk_plugin_wazuh/releases/latest) and install it in your checkmk site.

## Configuration

1. **Create an API user** in Wazuh with the built-in role `readonly`. On Wazuh 4.14, this role may not read tasks: also assign a role of your own with the policy `task_status_task`. Without a permission, the affected services get no data and the service *Wazuh API* names the refused query.

2. **Create a rule** at Setup > Agents > Other integrations > **Wazuh SIEM/XDR**:

   | Option | Meaning |
   |--------|---------|
   | API address | Host name or IP address of the API; default is the IP address of the host |
   | Cluster node | Node this host stands for; default is the node that answers |
   | API port, timeout | Default 55000 and 30 seconds per query |
   | Username, password | The password is handed over through the password store |
   | Disable certificate verification | For the self-signed certificate of a default installation |
   | Piggyback options | Data for disconnected or all agents, on 4.14 also SCA and syscheck |
   | Wazuh indexer | Vulnerabilities, alerts and on 5.0 SCA per host, see below |
   | Query ... every | How often slowly changing data is queried, see below |

3. **Configure the host**: set "Checkmk agent / API integrations" to "Configured API integrations, no Checkmk agent".

4. Run a service discovery and activate the changes.

### Security state per host (Wazuh indexer)

The server API has no vulnerabilities and no alerts, they are in the indexer. To get them on the hosts of the agents:

1. Create a role in the indexer that may only read these indices, and a user with this role. In the dashboard: Indexer management > Security. Or as administrator with the REST API:

   ```bash
   curl -k -u admin -X PUT https://<INDEXER>:9200/_plugins/_security/api/roles/checkmk \
     -H 'Content-Type: application/json' -d '{
       "index_permissions": [{
         "index_patterns": [
           "wazuh-states-vulnerabilities*", "wazuh-states-inventory-packages*",
           "wazuh-states-sca*", "wazuh-findings-v5-*", "wazuh-alerts-4.x-*"
         ],
         "allowed_actions": ["read"]
       }]
     }'
   curl -k -u admin -X PUT https://<INDEXER>:9200/_plugins/_security/api/internalusers/checkmk \
     -H 'Content-Type: application/json' \
     -d '{"password": "<PASSWORD>", "opendistro_security_roles": ["checkmk"]}'
   ```

2. In the rule, select *Include active agents in piggyback* and fill in *Wazuh indexer*. The default address is that of the API.

The special agent sends one or two queries per kind of data and 500 agents, not per agent, and most of them not in every run (see *Slowly changing data*). If the indexer is short of memory for a moment, the query is repeated. If a query fails, the service *Wazuh API* reports the reason; all other services keep working.

- **Vulnerabilities** need the vulnerability detection of Wazuh. If it is switched off, *Wazuh API* reports that. A host without vulnerabilities is OK only if Wazuh has its package list, otherwise the service is UNKNOWN. Vulnerabilities still under evaluation are not counted. Like in the Wazuh dashboard, a vulnerability counts once for every package it affects. The age is the time since Wazuh found it in the installed version: it starts again when a package is updated to a version that is still vulnerable. Critical vulnerabilities that affect all versions of a package do not count for the age, because there is no update to install; the service shows their number.
- **Alerts**: on 4.14 rule level 15 and higher is critical, 12 to 14 is high; on 5.0 these are findings with these levels. Wazuh also writes an alert for every vulnerability it finds; these are not counted, *Wazuh Vulnerabilities* shows them.
- Disconnected agents keep the services, with the last known state.
- Agents are matched by their name. If several Wazuh clusters write to one indexer, agents with the same name in two clusters are added up.

### Cluster

One host for the master is enough for the services of the whole cluster. To monitor the workers as well, create a host per worker with a rule that has the master as *API address* and the name of the worker as *Cluster node*. Workers of Wazuh 5.0 have no API of their own. These hosts get only the services of their node; *Wazuh Manager* is CRIT if the node is not connected. On the host of the master, set the expected number of nodes in the rule for *Wazuh Cluster*: a stopped worker simply disappears from the list of Wazuh.

### Slowly changing data

Not everything is queried in every run. Until the next query, the services show the last data, and Checkmk shows its age. Both intervals can be set in the rule, 0 queries everything in every run.

| Data | Default |
|------|---------|
| Status of agents, daemons and cluster, logs, tasks, alerts | every run |
| Vulnerabilities | 15 minutes |
| SCA, syscheck, TLS certificate, outdated agents, ruleset | 1 hour |

- After an update of a host, *Wazuh Vulnerabilities* therefore follows up to 15 minutes later than Wazuh.
- A new agent is queried at once. As long as Wazuh has no scan of it, the query is repeated every 5 minutes.
- If a query fails, the services keep the last data, *Wazuh API* reports the error and the query is repeated in the next run. If that lasts, Checkmk marks the services as stale.

### Many agents

On 4.14, SCA and syscheck take one query each per active agent. The Wazuh API allows 300 queries per minute by default (`max_request_per_minute`), for all its users together. The special agent therefore sends at most 100 of these queries per run, the oldest data first. With one run per minute, that is enough for about 3000 agents with both options; after the setup it takes some minutes until all hosts have data. With an interval of 0 there is no such limit: when the API refuses more queries, the remaining agents get no data and the service *Wazuh API* reports it.

Checkmk stops a special agent after 60 seconds. The agent therefore sends no more queries after 50 seconds: the services that got data keep it, and the service *Wazuh API* reports what is missing.

### Which agents get piggyback data

With only *disconnected agents* selected, the data of an agent ends as soon as it is active again: its host then keeps the last state, *disconnected*. This suits hosts that are created and removed automatically. To monitor hosts permanently, also select *Include active agents*. SCA and syscheck exist only for active agents and need this option, too.

### Piggyback host names

The name of the agent in lower case; everything but letters, digits and `-` becomes `-`, also dots and underscores (`web_1.example` is the host `web-1-example`). If two agents would get the same name, the agent ID is appended.

## Upgrading from 0.0.5

- Existing rules keep working. Checkmk 2.4 is no longer supported.
- Counters of the daemons are now rates with new metric names; the graphs of the old counters end.
- The queue usage is now a real percentage and the service can alert. For analysisd it was too low by a factor of 100, for remoted it was a number of messages. The metric names are the same, so old values in the graphs have the old scale.
- The password no longer appears in the process list of the Checkmk server.
- Run a service discovery to get the new services.

## Testing

```bash
~/local/lib/python3/cmk_addons/plugins/wazuh/libexec/agent_wazuh \
    --hostname <ADDRESS> --username <USER> --password '<PASSWORD>' --no-cert-check \
    --vulnerabilities-interval 0 --scans-interval 0    # do not use stored data
cmk --debug -vI <hostname>
```

**Note**: The Wazuh API runs on port 55000 by default (not 443, which is the dashboard).

## Default Thresholds

### Wazuh Agents
| Metric | WARN | CRIT |
|--------|------|------|
| Disconnected agents | 1 | 5 |
| Disconnected % | - | - |
| Never connected | 5 | 10 |
| Pending | 10 | 20 |

### Wazuh Manager
Required processes (CRIT if not running): analysisd, remoted, modulesd, db; on 4.14 also syscheckd, logcollector and execd, on 5.0 also clusterd.

### Wazuh Node Readiness
WARN if a daemon is not ready.

### Wazuh Agent TLS Certificate
| Metric | WARN | CRIT |
|--------|------|------|
| Remaining validity | 30 days | 7 days |

### Wazuh Daemon Stats
| Metric | WARN | CRIT |
|--------|------|------|
| Queue usage | 70% | 90% |

### Wazuh Logs
| Metric | WARN | CRIT |
|--------|------|------|
| Errors | 1 | 10 |
| Warnings | - | - |

A critical entry is always CRIT. Warnings do not alert by default because Wazuh logs many of them in normal operation.

### Wazuh Agents Outdated
| Metric | WARN | CRIT |
|--------|------|------|
| Outdated agents | 1 | 5 |

### Wazuh Tasks
| Metric | WARN | CRIT |
|--------|------|------|
| Failed tasks | 1 | 5 |

### Wazuh SCA (per agent)
| Metric | WARN | CRIT |
|--------|------|------|
| Score below | - | - |
| Failed checks | - | - |

A freshly installed system fails hundreds of checks of a CIS benchmark. Set the levels by rule to match your own hardening.

### Wazuh Vulnerabilities (per agent)
| Metric | WARN | CRIT |
|--------|------|------|
| Age of the oldest critical one | 30 days | 90 days |
| Number of critical, high | - | - |

### Wazuh Alerts (per agent)
| Metric, last hour | WARN | CRIT |
|--------|------|------|
| Critical | 1 | 5 |
| High | - | - |

### Wazuh Syscheck (per agent)
| Metric | WARN | CRIT |
|--------|------|------|
| Scan age | 1 day | 2 days |

## Development

`tests/` runs without Wazuh, on answers recorded from 4.14.12 and 5.0.0. `tests/integration/wazuh4.sh` and `wazuh5.sh` start a real cluster (master, worker, agents) in Docker, one at a time, optionally with an indexer; see the comments in the scripts.

## License

GPL 2.0

## Version

See [Changelog.md](Changelog.md)
