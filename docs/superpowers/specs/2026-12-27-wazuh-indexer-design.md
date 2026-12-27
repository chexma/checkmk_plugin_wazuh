# Security state per host, read from the Wazuh indexer

Status: draft, waiting for approval

## Why

A normal host shows whether its Wazuh agent is connected, on 4.14 also SCA and
syscheck. Open vulnerabilities and alerts are missing. The server API does not
have them; in 5.0 it lost SCA and FIM as well. All of this is in the indexer.

## Goals

- Piggyback hosts show open vulnerabilities, recent severe alerts and, on 5.0, SCA.
- Optional: rules without an indexer behave as in 1.0.1.
- One query per kind of data for all agents, never one per agent.

Not goals: lists of packages, ports, processes or changed files; replacing the
Wazuh dashboard; totals on the manager host. Anti-goal: every host permanently
yellow or red because of normal findings.

## Approaches

1. **Extend the special agent (chosen as proposal).** One rule, one host. The
   agent already maps agent IDs to piggyback names.
2. A second special agent for the indexer. Separate failure domain, but a second
   rule and host, and it needs the server API anyway for the host names.
3. Server API only. Not possible, the data is not there.

## Services on the host of each active agent

| Service | Content | Default levels |
|---|---|---|
| Wazuh Vulnerabilities | open ones by severity, age of the oldest critical one, most affected packages in the details | oldest critical one: WARN 30 days, CRIT 90 days; counts: none |
| Wazuh Alerts | critical and high alerts of the last hour, most frequent rules in the details | critical: WARN 1, CRIT 5; high: none |
| Wazuh SCA (existing) | now also on 5.0 | unchanged |
| Wazuh Agent (existing) | 4.14: group configuration synced | not synced: WARN |

- Vulnerabilities still under evaluation are not counted.
- Alert severity 4.14: rule level 12-14 is high, 15 and more is critical. 5.0
  has the level as text.
- SCA score = passed / (passed + failed), as 4.14 calculates it.
- An agent without vulnerabilities is OK only if the indexer has its package
  inventory. Otherwise UNKNOWN "not scanned". An index without any vulnerability
  is UNKNOWN for all, detection is probably off.
- If the indexer fails, the service Wazuh API is WARN and names the query; the
  services of the server API are not affected.

## Rule

New optional block "Wazuh indexer": address (default: that of the API), port
(9200), user, password, certificate check, and which data to fetch. The password
goes through the password store. The services need piggyback data for active
agents; the help says so.

The indexer user needs `read` on `wazuh-states-vulnerabilities*`,
`wazuh-states-sca*`, `wazuh-states-inventory-packages*`, `wazuh-findings-v5-*`
and `wazuh-alerts-4.x-*`. The README gets the role as JSON.

## Facts, measured on an indexer 5.0.0 (2026-12-27)

- 1350 agents, 27000 vulnerabilities: one aggregation, 190 ms, 809 KB. SCA: 47 ms.
- A user with only `read` on these patterns can run them; other indices answer 403.
- 5.0: `wazuh.agent.id`, `vulnerability.severity`, `vulnerability.detected_at`,
  `policy.id`, `check.result`, `wazuh.rule.level` and `wazuh.rule.title` are
  keywords or dates. Results are capitalised (`Passed`), compare without case.
- 4.14 (from its templates): `agent.id` instead of `wazuh.agent.id`; alerts have
  `timestamp`, `rule.level` as a number and `rule.description`.

## To verify while building

- Against a real 4.14 indexer, and on 5.0 with data from real agents. So far the
  documents were synthetic.
- Whether several Wazuh clusters can share an indexer: agent IDs would collide,
  then filter by the name of the cluster.
- The CVE feed needs more than 10 GB of disk. Tests use synthetic vulnerabilities.
