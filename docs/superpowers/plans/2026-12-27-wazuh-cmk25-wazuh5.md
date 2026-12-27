# Wazuh plugin for Checkmk 2.5, Wazuh 4.14 and 5.0: Implementation Plan

> **For agentic workers:** execute with superpowers:executing-plans, task by task.

**Goal:** One plugin on Checkmk 2.5 that monitors Wazuh 4.14 and 5.0 with the same services and rules.

**Architecture:** The special agent detects the Wazuh major version and normalises both APIs into one section format. Checks do not know the version, except for the list of processes that exist.

**Tech stack:** Python 3.13 (Checkmk site), `requests`, `cmk.agent_based.v2`, `cmk.rulesets.v1`, `cmk.graphing.v1`, `cmk.server_side_calls.v1`, `cmk.password_store.v1_unstable`, pytest, Docker.

**Spec:** `docs/superpowers/specs/2026-12-27-wazuh-cmk25-wazuh5-design.md`

## Global constraints

- `version.min_required` = `2.5.0`, package version `1.0.0`. No MKP build, no push.
- Service names and ruleset names from 0.0.5 stay; saved 0.0.5 rules must still load.
- Only `cmk.password_store.v1_unstable` is used from the unstable APIs.
- black/isort/flake8, line length 100.
- Test passwords and certificates only in `temp/` (ignored by git), never in fixtures.

## Facts measured on live 5.0.0

- `/manager/*` answers 404 with `{"title", "detail"}`; an unknown node answers error 1730.
- `/cluster/{node}/status`: daemon dicts next to a top-level bool `ready`; no `apid` on the worker.
- `daemons/stats`: remoted and db use `metrics`, analysisd uses a flat `global` list of `{name, type, enabled, value}`.
- Queue percentages in analysisd: `router.queue.usage.percent`, `router.queue.bytes.usage.percent`, `indexer.queue.usage.percent`.
- Received events: `server.events.received`; dropped: `router.events.dropped`, `indexer.events.dropped`.
- `wazuh-db` `time.execution` is a running total in milliseconds.
- `tz_offset` is a string (`+0000`), the spec says integer.

## Facts measured on live 4.14.12

- analysisd `queues.*.usage` is a fraction: a full queue reports 1 (measured under load), although the spec says percentage. 0.0.5 compared it with 70/90 and could never alert.
- Dropped events: `events.received_breakdown.dropped_breakdown` (nested counters).
- An unknown node answers HTTP 200 with `failed_items` (5.0: HTTP 404).
- Agent versions read `Wazuh v4.14.12` (5.0: `v5.0.0`).
- The CVE feed of the vulnerability detector takes about 5 GB per node within a minute; the test clusters switch it off and are killed when the host has less than 5 GB left.
- Both versions: 300 requests per minute, 5.0 also 10 logins per minute.

## Section formats (all JSON, `sep(0)`)

- `wazuh_api`: `api_version, revision, hostname, timestamp, node, manager_version, manager_type, manager_path, manager_tz_name, manager_tz_offset, errors: [{endpoint, error}]`
- `wazuh_manager`: `{major: int, node_type: str, processes: {name: "running"|"stopped"|...}}`
- `wazuh_readiness`: `{daemon: {ready: bool|null, reason: str, not_ready: [str]}}`
- `wazuh_tls`: the affected item of `/daemons/remoted/tls`
- `wazuh_daemon_stats`: `{daemon: {uptime: iso, counters: {}, gauges: {}, queues: {name: percent}}}`
- Others as in 0.0.5. `wazuh_cluster` nodes have `n_active_agents` only when reported.
- Daemon names always without the `manager-` infix (`wazuh-remoted`).

## Review focus

1. API user without permissions (403 on some endpoints): named in "Wazuh API", never a silent OK.
2. Daemon restarted between two checks (counter falls): no crash, no negative rate.
3. Two agents whose names map to the same piggyback host: no data lost silently.
4. Agent names with dots or upper case: same piggyback host name as in 0.0.5.
5. Empty lists and `n/a` timestamps on a fresh installation: no crash.

## Tasks

### Task 1: Test instances and recorded fixtures
Files: `tests/integration/wazuh5.sh`, `tests/integration/wazuh4.sh`, `tests/fixtures/{v4,v5}/*.json`
- [ ] Both clusters start with master, worker, two active, one disconnected, one never connected agent
- [ ] Record every endpoint used; check that no token, key or password is in the fixtures
- [ ] Answer the open 4.14 questions of the spec (queue scale, rate limit); commit

### Task 2: API client
Files: `plugins/wazuh/libexec/agent_wazuh`, `tests/test_client.py`
Produces: `WazuhClient(address, port, username, password, verify, timeout)` with `get(path, params=None) -> dict`, `items(path, params=None) -> list[dict]`, `paged(path) -> list[dict]`; `WazuhError(message)`, `RateLimited(WazuhError)`
- [ ] Tests: re-login once on 401; 403/404/429 become `WazuhError` with the API's `detail`; API error codes with HTTP 200 and `failed_items`; `paged` reads 1201 agents in three pages; the password is in no message
- [ ] Implement, tests green, commit

### Task 3: Version detection and collectors
Produces: `parse_major(api_version: str) -> int`, `CollectorV4(client, node)`, `CollectorV5(client, node)`; `main()`
- [ ] Tests on both fixture sets: the section formats above; one failing endpoint keeps the other sections and is listed in `errors`; 3.x and 6.x abort with a message; with `--node` no cluster-wide sections and no piggyback; on 429 per-agent queries stop
- [ ] Implement, tests green, commit

### Task 4: Shared check helpers and check plugins
Files: `plugins/wazuh/lib.py`, `plugins/wazuh/agent_based/*.py`, new `wazuh_readiness.py`, `wazuh_tls.py`
Produces: `parse_json(string_table)`, `parse_timestamp(str) -> float | None`
- [ ] Tests first for each behaviour in the spec's service table, for the review focus and for saved 0.0.5 parameters
- [ ] Implement; missing item: yield nothing (Checkmk reports it); commit

### Task 5: Rulesets, server-side call, graphing, man pages
- [ ] Tests: 0.0.5 rule values load (`migrate`); `--password-id` receives the secret; host without IP uses its name
- [ ] Item conditions for daemon and SCA rules; time spans; address and node fields; every emitted metric has a definition; a man page per check; commit

### Task 6: End to end in Checkmk
- [ ] For each version: rule, discovery, check, piggyback host, graphs, password not in `ps`
- [ ] Failure scenarios of the spec; fix what they show, test first; commit

### Task 7: README, Changelog, manifest, full CI run
- [ ] `.devcontainer/ci.sh` steps all green; fresh code review of the branch; test instances removed
