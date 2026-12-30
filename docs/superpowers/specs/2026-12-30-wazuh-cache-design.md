# Slowly changing data is not queried in every run

Status: approved on 2026-12-30

## Why

On 4.14, SCA and syscheck take one API query each per active agent and run. With
the limit of the API (300 queries per minute for all users) that ends at about 140
agents. Wazuh repeats these scans only every 12 hours. The indexer counts all open
vulnerabilities of all agents every minute, although the package lists are at most
hourly. There is no bulk endpoint in 4.14; the queries of the indexer are already one
per 500 agents. Parallel queries gain almost nothing (measured: 40 in 0.30 s, with
8 at once 0.23 s) and do not help against the limit.

## Approaches

1. **Cache in the special agent, in the storage of Checkmk (chosen).** Checkmk
   keeps a `cached(time,interval)` header of a piggyback section as it is.
2. Longer check interval of the whole special agent. No code, but the state of the
   agents and the daemons is then late as well.
3. A second special agent for slow data. A second rule and host.

## Behaviour

| Interval | Data |
|---|---|
| every run | agents, daemons, cluster, logs, tasks, alerts |
| 15 minutes | vulnerabilities |
| 1 hour | SCA, syscheck, TLS certificate, outdated agents, ruleset |

- Both intervals can be set in the rule, 0 switches the cache off.
- At most 100 queries per agent and run, the oldest data first (4.14).
- "Nothing yet" (no scan, no package list) is asked again after 5 minutes.
- An agent without stored data is queried at once, not after the interval.
- If a query fails, the last data is written with its age, *Wazuh API* reports the
  error, and the query is repeated in the next run. Checkmk marks the services stale.
- Another version of Wazuh, user or indexer: the stored data is not used.
- The token is not stored, 2.5 has only storage in plain text.
