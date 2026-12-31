# Reference

Services, default levels and behaviour of the plugin in detail. For the setup see [Installation](installation.md). Each service also has a man page in Checkmk.

- [Services](#services)
- [Default levels](#default-levels)
- [Security state per host](#security-state-per-host)
- [Query intervals](#query-intervals)
- [Many agents](#many-agents)
- [Hosts of the agents](#hosts-of-the-agents)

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

Services marked *indexer* need the option *Wazuh indexer*, see [Installation](installation.md#3-indexer-user). Wazuh 5.0 has no API for the services marked 4.14 only. After an upgrade they become stale; run a service discovery to remove them.

## Default levels

### Wazuh Agents
| Metric | WARN | CRIT |
|--------|------|------|
| Disconnected agents | 1 | 5 |
| Disconnected % | - | - |
| Never connected | 5 | 10 |
| Pending | 10 | 20 |

### Wazuh Manager
Required processes (CRIT if not running): analysisd, remoted, modulesd, db; on 4.14 also syscheckd, logcollector and execd, on 5.0 also clusterd.

### Wazuh Cluster
CRIT if the cluster is enabled but not running, WARN during a synchronisation. The number of nodes is only checked if it is set in the rule.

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

### Wazuh Agent (per agent)
| Metric | WARN | CRIT |
|--------|------|------|
| Time since the last keepalive | 1 hour | 1 day |

WARN if the agent is disconnected, pending or never connected, or if the configuration of its groups did not arrive (4.14).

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

## Security state per host

The special agent sends one or two queries per kind of data and 500 agents, not per agent, and most of them not in every run (see [Query intervals](#query-intervals)). If the indexer is short of memory for a moment, the query is repeated. If a query fails, the service *Wazuh API* reports the reason; all other services keep working.

- **Vulnerabilities** need the vulnerability detection of Wazuh. If it is switched off, *Wazuh API* reports that. A host without vulnerabilities is OK only if Wazuh has its package list, otherwise the service is UNKNOWN. Vulnerabilities still under evaluation are not counted. Like in the Wazuh dashboard, a vulnerability counts once for every package it affects. The age is the time since Wazuh found it in the installed version: it starts again when a package is updated to a version that is still vulnerable. Critical vulnerabilities that affect all versions of a package do not count for the age, because there is no update to install; the service shows their number.
- **Alerts**: on 4.14 rule level 15 and higher is critical, 12 to 14 is high; on 5.0 these are findings with these levels. Wazuh also writes an alert for every vulnerability it finds; these are not counted, *Wazuh Vulnerabilities* shows them.
- Disconnected agents keep the services, with the last known state.
- Agents are matched by their name. If several Wazuh clusters write to one indexer, agents with the same name in two clusters are added up.

## Query intervals

Not everything is queried in every run. Until the next query, the services show the last data, and Checkmk shows its age. Both intervals can be set in the rule, 0 queries everything in every run.

| Data | Default |
|------|---------|
| Status of agents, daemons and cluster, logs, tasks, alerts | every run |
| Vulnerabilities | 15 minutes |
| SCA, syscheck, TLS certificate, outdated agents, ruleset | 1 hour |

- After an update of a host, *Wazuh Vulnerabilities* therefore follows up to 15 minutes later than Wazuh.
- A new agent is queried at once. As long as Wazuh has no scan of it, the query is repeated every 5 minutes.
- If a query fails, the services keep the last data, *Wazuh API* reports the error and the query is repeated in the next run. If that lasts, Checkmk marks the services as stale.

## Many agents

On 4.14, SCA and syscheck take one query each per active agent. The Wazuh API allows 300 queries per minute by default (`max_request_per_minute`), for all its users together. The special agent therefore sends at most 100 of these queries per run, the oldest data first. With one run per minute, that is enough for about 3000 agents with both options; after the setup it takes some minutes until all hosts have data. With an interval of 0 there is no such limit: when the API refuses more queries, the remaining agents get no data and the service *Wazuh API* reports it.

Checkmk stops a special agent after 60 seconds. The agent therefore sends no more queries after 50 seconds: the services that got data keep it, and the service *Wazuh API* reports what is missing.

## Hosts of the agents

With only *disconnected agents* selected, the data of an agent ends as soon as it is active again: its host then keeps the last state, *disconnected*. This suits hosts that are created and removed automatically. To monitor hosts permanently, also select *Include active agents*. SCA and syscheck exist only for active agents and need this option, too.

The name of the agent in lower case; everything but letters, digits and `-` becomes `-`, also dots and underscores (`web_1.example` is the host `web-1-example`). If two agents would get the same name, the agent ID is appended.
