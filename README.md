# Wazuh CheckMK Plugin

A Checkmk 2.5 special agent plugin for monitoring [Wazuh](https://wazuh.com/) SIEM/XDR 4.14 and 5.0 via the server API.
The version of Wazuh is detected automatically; services and rules stay the same when Wazuh is upgraded.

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
| **Wazuh Agent** | Status, version, last keepalive | 4.14, 5.0 |
| **Wazuh SCA %s** | Security Configuration Assessment per policy | 4.14 |
| **Wazuh Syscheck** | Age of the last file integrity scan | 4.14 |

Wazuh 5.0 has no API for the services marked 4.14 only. After an upgrade they become stale; run a service discovery to remove them.

## Requirements

- Checkmk 2.5.0 or later
- Wazuh 4.14 or 5.0 with the server API (default port 55000)
- An API user with read access, see below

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

3. **Configure the host**: set "Checkmk agent / API integrations" to "Configured API integrations, no Checkmk agent".

4. Run a service discovery and activate the changes.

### Cluster

One host for the master is enough for the services of the whole cluster. To monitor the workers as well, create a host per worker with a rule that has the master as *API address* and the name of the worker as *Cluster node*. Workers of Wazuh 5.0 have no API of their own. These hosts get only the services of their node; *Wazuh Manager* is CRIT if the node is not connected. On the host of the master, set the expected number of nodes in the rule for *Wazuh Cluster*: a stopped worker simply disappears from the list of Wazuh.

### Many agents

SCA and syscheck take one query each per active agent. The Wazuh API allows 300 queries per minute by default (`max_request_per_minute`), enough for about 140 agents with both options. When the limit is reached, the remaining agents get no SCA and syscheck data and the service *Wazuh API* reports it. Raise the limit in Wazuh, or give the special agent a longer check interval.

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
    --hostname <ADDRESS> --username <USER> --password '<PASSWORD>' --no-cert-check
cmk --debug -vI <hostname>
```

**Note**: The Wazuh API runs on port 55000 by default (not 443, which is the dashboard).

## Default Thresholds

### Wazuh Agents
| Metric | WARN | CRIT |
|--------|------|------|
| Disconnected agents | 1 | 5 |
| Disconnected % | 5% | 10% |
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
| Score below | 70% | 50% |
| Failed checks | 10 | 25 |

### Wazuh Syscheck (per agent)
| Metric | WARN | CRIT |
|--------|------|------|
| Scan age | 1 day | 2 days |

## Development

`tests/` runs without Wazuh, on answers recorded from 4.14.12 and 5.0.0. `tests/integration/wazuh4.sh` and `wazuh5.sh` start a real cluster (master, worker, agents) in Docker, one at a time; see the comments in the scripts.

## License

GPL 2.0

## Version

See [Changelog.md](Changelog.md)
