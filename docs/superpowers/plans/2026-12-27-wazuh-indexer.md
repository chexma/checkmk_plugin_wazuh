# Security state per host from the indexer: plan

Spec: `docs/superpowers/specs/2026-12-27-wazuh-indexer-design.md`

- [x] Test cluster: `wazuh5.sh indexer`, `wazuh4.sh indexer`, no internet for the indexer
- [x] Special agent: `IndexerClient.search`, options `--indexer-*`, piggyback sections
      `vulnerabilities`, `alerts`, on 5.0 `sca`; `group_config_status` in `agent`
- [x] Checks `wazuh_vulnerabilities`, `wazuh_alerts`; `wazuh_sca` without evaluated
      checks; `wazuh_agent` with configuration status
- [x] Rules, call of the special agent, graphs, man pages, manifest
- [x] Fixtures from real 4.14 and 5.0 indexers, unit tests, tests in the site
- [x] README with the indexer role, changelog

Decisions that differ from the draft, after looking at real data:

- Agents are matched by name, not by ID: names are unique in a cluster, IDs collide
  when clusters share an indexer. Queries name the agents, 500 at a time.
- "Detection off" comes from the manager (5.0: status, 4.14: configuration) and is
  reported by the service Wazuh API. An empty index alone says nothing: a small,
  patched installation has no vulnerabilities.
- Disconnected agents keep these services, their last known state is still open.
