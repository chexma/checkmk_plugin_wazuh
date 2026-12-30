# CHANGELOG

- **1.1.1** - 30.12.2026 - Fewer queries, fewer false alarms, found on real servers
  - Slowly changing data is not queried in every run any more: vulnerabilities every 15 minutes; SCA, syscheck, TLS certificate, outdated agents and ruleset every hour. Checkmk shows the age of the data. Two new options in the rule set the intervals, 0 queries everything in every run as before
  - SCA and syscheck on Wazuh 4.14: at most 100 queries per run, spread over several runs. Before, the request limit of the API was reached with about 140 agents
  - If one of these queries fails, the services keep the last data instead of losing it; Wazuh API reports the error
  - Wazuh Alerts: alerts about found vulnerabilities are not counted any more. Whenever new vulnerabilities became known, or after an update to a version that is still vulnerable, the service alerted although Wazuh Vulnerabilities shows them already (4.14 and 5.0)
  - Wazuh SCA: no default levels any more, a freshly installed Windows Server 2025 or Ubuntu 26.04 was always CRIT. Levels set by rule stay as they are
  - Wazuh Agents: no default levels for the share of disconnected agents any more, with up to 10 agents a single one was CRIT. The levels for their number stay (WARN from 1, CRIT from 5)
  - Wazuh Vulnerabilities: critical ones without an update (all versions of the package are affected) no longer count for the age of the oldest critical one. A fully patched Ubuntu 26.04 would have alerted after 30 days. Their number is shown
  - Wazuh Vulnerabilities: the perfometer has one bar for critical and one for high, before it was full from about 50 vulnerabilities on; new graph with the critical ones only
  - Wazuh Agents Outdated: new perfometer

- **1.1.0** - 27.12.2026 - Security state per host, more robust special agent
  - New services per host from the Wazuh indexer: Wazuh Vulnerabilities (open ones by severity, age of the oldest critical one) and Wazuh Alerts (critical and high alerts of the last hour). They need the new option "Wazuh indexer" and a user with read access, see README
  - Wazuh SCA is available on Wazuh 5.0 as well, through the indexer
  - Wazuh Agent: WARN if an active agent does not have the current configuration of its groups (4.14)
  - Wazuh SCA: no score of 0 % if no check of a policy was applicable
  - **Changed host labels**: `cmk/wazuh_agent`, `cmk/os_name` and `cmk/os_platform` are now `wazuh/agent`, `wazuh/os_name` and `wazuh/os_platform`, the prefix `cmk/` is reserved for Checkmk. Adapt rules and views that use them; the labels change with the next service discovery
  - Runs on Checkmk 3.0 (tested with the beta) as well, without names that 3.1 removes
  - Unexpected errors of the special agent create a crash report, without passwords
  - A hanging API no longer uses up the time limit of Checkmk: after the first timeout, queries wait 5 seconds at most, after the second one no more are sent. The services that got data keep it. The requests of one run end after 50 seconds, also if many answers are slow
  - A refused login is not repeated, so that the user does not get locked
  - Fixed: after an unexpected answer about an agent, the service Wazuh API could end up on the host of that agent
  - Fixed: user and node names with a leading "-" broke the call of the special agent
  - Readable messages instead of tracebacks for unusable addresses, unexpected answers and passwords with characters the API cannot read, e.g. "€"
  - An agent that appears twice while the list is read is written only once
  - Rules refuse an address with "https://", a path or spaces, an empty user name and empty process names
  - Rule help: SCA and syscheck data need the option for active agents; without it, the data of an agent ends when it is active again

- **1.0.1** - 27.12.2026 - Fewer false alarms
  - Wazuh Logs: warnings no longer alert by default, levels can still be set by rule

- **1.0.0** - 27.12.2026 - Wazuh 5.0, Checkmk 2.5
  - Support for Wazuh 5.0 next to 4.14; the version is detected automatically
  - Requires Checkmk 2.5
  - New services: Wazuh Node Readiness and Wazuh Agent TLS Certificate (5.0)
  - New options: API address and cluster node, e.g. to monitor workers through the master
  - The password is handed over through the password store, not on the command line
  - Wazuh API: WARN with endpoint and reason if single queries fail; before, they were dropped silently
  - Wazuh Agents: missing permission to read agents is reported instead of "0 agents, OK"
  - Wazuh Daemon: counters are shown as rates (new metric names), wazuh-db shows the time per query
  - Wazuh Daemon: queue usage is a real percentage; analysisd was too low by a factor of 100, remoted a number of messages
  - Wazuh Cluster: removed the check of the "extra-valid" sync, which the API does not report
  - Wazuh Syscheck: the levels also apply to a scan that does not finish
  - Wazuh Manager: a required process that is not reported is CRIT
  - Wazuh Tasks: timed out tasks count as failed
  - All agents are read, not only the first 500
  - When the request limit of the API is reached, no further agents are queried and the service Wazuh API reports it
  - Rules for daemons and SCA can be limited to single items
  - Man pages for all checks
  - Tests on recorded answers of Wazuh 4.14.12 and 5.0.0

- **0.0.5** - 07.10.2026 - Bug fix, maintenance
  - Fixed Wazuh Cluster always reporting "disabled": `GET /cluster/status` returns `data.enabled`, not `data.affected_items[0].enabled`
  - Wazuh Cluster: node name and type now come from `GET /cluster/local/info`
  - Fixed wazuh-db execution time metric (always 0)
  - Fixed crashes of Daemon, Agent and Syscheck checks when the manager clock runs ahead of the Checkmk server
  - Wazuh API: removed "Manager name" (the API does not provide it)
  - Fixed default scan age levels of the Wazuh Syscheck check: they did not validate against its ruleset
  - Added unit tests based on the Wazuh API spec
  - Moved the repository to checkmk-plugin-template (devcontainer for Checkmk 2.5, CI)
  - Code formatted with black/isort; flake8 findings fixed

- **0.0.4** - 26.11.2025 - Bug fix
  - Fixed agent summary parsing: API returns `data.connection.*` not `data.affected_items[0].*`

- **0.0.2** - 26.11.2025 - Extended monitoring capabilities
  - New services: Daemon Stats, Logs, Ruleset, Outdated Agents, Tasks
  - New piggyback services: SCA (Security Configuration Assessment), Syscheck
  - Added 40+ new metrics with graphs and perfometers
  - Added configurable thresholds for all new checks
  - Updated special agent with 8 new API endpoints
  - Added piggyback options for SCA and Syscheck data collection

- **0.0.1** - 26.11.2025 - First Version of special agent